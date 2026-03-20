import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { GhostPerps } from "../target/types/ghost_perps";
import {
  getArciumEnv,
  getCompDefAccAddress,
  getCompDefAccOffset,
  getMXEAccAddress,
  getMXEPublicKey,
  getClusterAccAddress,
  getMempoolAccAddress,
  getExecutingPoolAccAddress,
  getComputationAccAddress,
  awaitComputationFinalization,
  RescueCipher,
  ArciumEnvironment,
  getLookupTableAddress,
  uploadCircuit,
} from "@arcium-hq/client";
import { x25519 } from "@noble/curves/ed25519";
import { randomBytes } from "crypto";
import * as os from "os";
import * as fs from "fs";
import * as path from "path";
import { expect } from "chai";

function deserializeLE(bytes: Uint8Array): bigint {
  let result = BigInt(0);
  for (let i = bytes.length - 1; i >= 0; i--) {
    result = (result << BigInt(8)) | BigInt(bytes[i]);
  }
  return result;
}

function readKpJson(path: string): anchor.web3.Keypair {
  const raw = JSON.parse(fs.readFileSync(path, "utf-8"));
  return anchor.web3.Keypair.fromSecretKey(Uint8Array.from(raw));
}

describe("GhostPerps", () => {
  anchor.setProvider(anchor.AnchorProvider.env());
  const program = anchor.workspace.GhostPerps as Program<GhostPerps>;
  const provider = anchor.getProvider() as anchor.AnchorProvider;
  const arciumEnv: ArciumEnvironment = getArciumEnv();
  const owner = readKpJson(`${os.homedir()}/.config/solana/id.json`);

  const [vaultPda] = anchor.web3.PublicKey.findProgramAddressSync(
    [Buffer.from("vault"), owner.publicKey.toBuffer()],
    program.programId
  );

  it("1. Init computation definitions", async () => {
    console.log("\n--- Initializing computation definitions ---");

    const liqOffset = Buffer.from(getCompDefAccOffset("check_liquidation")).readUInt32LE();
    const pnlOffset = Buffer.from(getCompDefAccOffset("compute_pnl")).readUInt32LE();
    console.log("check_liquidation offset:", liqOffset);
    console.log("compute_pnl offset:", pnlOffset);

    // LUT address: offset 255 in MXE account data = lut_offset_slot
    const mxeAccInfo = await program.provider.connection.getAccountInfo(getMXEAccAddress(program.programId));
    const mxeAddr = getMXEAccAddress(program.programId);
    const lutOffsetSlot = mxeAccInfo!.data.readBigUInt64LE(255);
    const slotBytes = Buffer.alloc(8);
    slotBytes.writeBigUInt64LE(lutOffsetSlot);
    const [lutAddress] = anchor.web3.PublicKey.findProgramAddressSync(
      [mxeAddr.toBuffer(), slotBytes],
      anchor.web3.AddressLookupTableProgram.programId
    );
    console.log("LUT address:", lutAddress.toString());

    try {
      const r1 = await program.methods.initCheckLiquidationCompDef()
        .accountsPartial({
          payer: owner.publicKey,
          mxeAccount: getMXEAccAddress(program.programId),
          compDefAccount: getCompDefAccAddress(program.programId, liqOffset),
          addressLookupTable: lutAddress,
        })
        .signers([owner]).rpc({ commitment: "confirmed" });
      console.log("check_liquidation initialized:", r1);
    } catch(e: any) {
      console.log("check_liquidation FULL ERROR:", e.toString());
    }

    try {
      const r2 = await program.methods.initComputePnlCompDef()
        .accountsPartial({
          payer: owner.publicKey,
          mxeAccount: getMXEAccAddress(program.programId),
          compDefAccount: getCompDefAccAddress(program.programId, pnlOffset),
          addressLookupTable: lutAddress,
        })
        .signers([owner]).rpc({ commitment: "confirmed" });
      console.log("compute_pnl initialized:", r2);
    } catch(e: any) {
      console.log("compute_pnl FULL ERROR:", e.toString());
    }

    // Upload circuit bytecode for both comp defs
    console.log("Uploading check_liquidation circuit...");
    const liqCircuit = fs.readFileSync(path.join(__dirname, "../build/check_liquidation.arcis"));
    try {
      const sigs1 = await uploadCircuit(provider, "check_liquidation", program.programId, liqCircuit, true, 500, { commitment: "confirmed" });
      console.log("check_liquidation circuit uploaded, sigs:", sigs1.length);
    } catch(e: any) { console.log("check_liquidation upload FULL:", e.toString()); }

    console.log("Uploading compute_pnl circuit...");
    const pnlCircuit = fs.readFileSync(path.join(__dirname, "../build/compute_pnl.arcis"));
    try {
      const sigs2 = await uploadCircuit(provider, "compute_pnl", program.programId, pnlCircuit, true, 500, { commitment: "confirmed" });
      console.log("compute_pnl circuit uploaded, sigs:", sigs2.length);
    } catch(e: any) { console.log("compute_pnl upload FULL:", e.toString()); }
  });

  it("2. Deposit collateral", async () => {
    console.log("\n--- Depositing collateral ---");
    const sig = await program.methods.depositCollateral(new anchor.BN(1_000_000))
      .accountsPartial({ payer: owner.publicKey, userVault: vaultPda })
      .signers([owner]).rpc({ commitment: "confirmed" });
    console.log("Deposit sig:", sig);
    const vault = await program.account.userVault.fetch(vaultPda);
    console.log("Vault collateral:", vault.collateral.toString());
    expect(vault.collateral.toNumber()).to.be.greaterThan(0);
  });

  it("3. Open encrypted position", async () => {
    console.log("\n--- Opening encrypted position ---");
    const vaultBefore = await program.account.userVault.fetch(vaultPda).catch(() => null);
    if (vaultBefore?.hasOpenPosition) {
      console.log("Position already open from previous run, continuing...");
      (global as any).positionPrivateKey = x25519.utils.randomPrivateKey();
      return;
    }

    const privateKey = x25519.utils.randomPrivateKey();
    const publicKey = x25519.getPublicKey(privateKey);
    const mxePublicKey = await getMXEPublicKey(provider, program.programId);
    console.log("MXE pubkey:", Buffer.from(mxePublicKey).toString("hex"));
    const sharedSecret = x25519.getSharedSecret(privateKey, mxePublicKey);
    const cipher = new RescueCipher(sharedSecret);
    const nonce = randomBytes(16);
    const ciphertext = cipher.encrypt(
      [BigInt(18432), BigInt(100000), BigInt(10000), BigInt(1)],
      nonce
    );

    const sig = await program.methods.openPosition(
      Array.from(ciphertext[0]),
      Array.from(publicKey),
      new anchor.BN(deserializeLE(nonce).toString()),
      new anchor.BN(100000)
    )
      .accountsPartial({ payer: owner.publicKey, userVault: vaultPda })
      .signers([owner]).rpc({ commitment: "confirmed" });

    console.log("Open position sig:", sig);
    const vault = await program.account.userVault.fetch(vaultPda);
    expect(vault.hasOpenPosition).to.equal(true);
    (global as any).positionPrivateKey = privateKey;
    (global as any).positionNonce = nonce;
  });

  it("4. Check liquidation (private compute)", async () => {
    console.log("\n--- Checking liquidation via Arcium MPC ---");
    const computationOffset = new anchor.BN(deserializeLE(randomBytes(8)).toString());

    const liquidationEventPromise = new Promise<any>((resolve) => {
      const listener = program.addEventListener("liquidationCheckEvent", (event) => {
        program.removeEventListener(listener);
        resolve(event);
      });
    });

    const vaultForLiq = await program.account.userVault.fetch(vaultPda);
    await program.methods.checkLiquidation(
      computationOffset,
      new anchor.BN(19000),
      Array.from(vaultForLiq.encryptedPosition),
      Array.from(vaultForLiq.positionPubKey),
      new anchor.BN(vaultForLiq.positionNonce.toString())
    )
      .accountsPartial({
        payer: owner.publicKey,
        userVault: vaultPda,
        computationAccount: getComputationAccAddress(arciumEnv.arciumClusterOffset, computationOffset),
        clusterAccount: getClusterAccAddress(arciumEnv.arciumClusterOffset),
        mxeAccount: getMXEAccAddress(program.programId),
        mempoolAccount: getMempoolAccAddress(arciumEnv.arciumClusterOffset),
        executingPool: getExecutingPoolAccAddress(arciumEnv.arciumClusterOffset),
        compDefAccount: getCompDefAccAddress(
          program.programId,
          Buffer.from(getCompDefAccOffset("check_liquidation")).readUInt32LE()
        ),
      })
      .signers([owner]).rpc({ commitment: "confirmed" });

    await awaitComputationFinalization(provider, computationOffset, program.programId, "confirmed");
    const event = await liquidationEventPromise;
    const privateKey = (global as any).positionPrivateKey;
    const mxePublicKey = await getMXEPublicKey(provider, program.programId);
    const sharedSecret = x25519.getSharedSecret(privateKey, mxePublicKey);
    const cipher = new RescueCipher(sharedSecret);
    const decrypted = cipher.decrypt([event.resultCiphertext], event.nonce);
    console.log("Liquidation flag (0=safe, 1=liquidate):", decrypted[0].toString());
    expect(decrypted[0]).to.equal(BigInt(0));
  });

  it("5. Close position & reveal PnL", async () => {
    console.log("\n--- Closing position via Arcium MPC ---");
    const computationOffset = new anchor.BN(deserializeLE(randomBytes(8)).toString());

    const closedEventPromise = new Promise<any>((resolve) => {
      const listener = program.addEventListener("positionClosedEvent", (event) => {
        program.removeEventListener(listener);
        resolve(event);
      });
    });

    const vaultForClose = await program.account.userVault.fetch(vaultPda);
    await program.methods.closePosition(
      computationOffset,
      new anchor.BN(19500),
      Array.from(vaultForClose.encryptedPosition),
      Array.from(vaultForClose.positionPubKey),
      new anchor.BN(vaultForClose.positionNonce.toString())
    )
      .accountsPartial({
        payer: owner.publicKey,
        userVault: vaultPda,
        computationAccount: getComputationAccAddress(arciumEnv.arciumClusterOffset, computationOffset),
        clusterAccount: getClusterAccAddress(arciumEnv.arciumClusterOffset),
        mxeAccount: getMXEAccAddress(program.programId),
        mempoolAccount: getMempoolAccAddress(arciumEnv.arciumClusterOffset),
        executingPool: getExecutingPoolAccAddress(arciumEnv.arciumClusterOffset),
        compDefAccount: getCompDefAccAddress(
          program.programId,
          Buffer.from(getCompDefAccOffset("compute_pnl")).readUInt32LE()
        ),
      })
      .signers([owner]).rpc({ commitment: "confirmed" });

    await awaitComputationFinalization(provider, computationOffset, program.programId, "confirmed");
    const event = await closedEventPromise;
    const privateKey = (global as any).positionPrivateKey;
    const mxePublicKey = await getMXEPublicKey(provider, program.programId);
    const sharedSecret = x25519.getSharedSecret(privateKey, mxePublicKey);
    const cipher = new RescueCipher(sharedSecret);
    const decrypted = cipher.decrypt([event.pnlCiphertext], event.nonce);
    console.log("Revealed PnL (cents):", decrypted[0].toString());
    const vault = await program.account.userVault.fetch(vaultPda);
    expect(vault.hasOpenPosition).to.equal(false);
    console.log("Position closed ✓");
  });
});
