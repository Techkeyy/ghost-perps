use arcis::*;

#[encrypted]
mod circuits {
    use arcis::*;

    // Position data — all private, never leaves the MPC nodes unencrypted
    pub struct PositionData {
        // Entry price in cents (e.g. 18432 = $184.32)
        entry_price: u64,
        // Size in USD cents
        size_usd: u64,
        // Collateral in USD cents
        collateral: u64,
        // 1 = long, 0 = short
        is_long: u8,
    }

    // Check if position is underwater — returns 1 if should liquidate, 0 if safe
    // oracle_price is PUBLIC (comes from price feed, anyone can see it)
    // but the position details stay fully encrypted
    #[instruction]
    pub fn check_liquidation(
        position: Enc<Shared, PositionData>,
        oracle_price: u64,
    ) -> Enc<Shared, u8> {
        let pos = position.to_arcis();

        // Compute unrealized PnL
        // For longs:  pnl = size * (oracle - entry) / entry
        // For shorts: pnl = size * (entry - oracle) / entry
        let price_diff_long: i64 = oracle_price as i64 - pos.entry_price as i64;
        let price_diff_short: i64 = pos.entry_price as i64 - oracle_price as i64;

        let price_diff: i64 = if pos.is_long == 1 {
            price_diff_long
        } else {
            price_diff_short
        };

        // pnl in cents = size_usd * price_diff / entry_price
        let pnl: i64 = (pos.size_usd as i64) * price_diff / (pos.entry_price as i64);

        // Effective collateral after pnl
        let effective_collateral: i64 = pos.collateral as i64 + pnl;

        // Liquidation threshold: collateral < 5% of position size (20x leverage max)
        let threshold: i64 = (pos.size_usd as i64) / 20;

        // 1 = liquidate, 0 = safe
        let should_liquidate: u8 = if effective_collateral < threshold { 1 } else { 0 };

        position.owner.from_arcis(should_liquidate)
    }

    // Compute final PnL at close — only this result gets revealed to the user
    #[instruction]
    pub fn compute_pnl(
        position: Enc<Shared, PositionData>,
        close_price: u64,
    ) -> Enc<Shared, i64> {
        let pos = position.to_arcis();

        let price_diff_long: i64 = close_price as i64 - pos.entry_price as i64;
        let price_diff_short: i64 = pos.entry_price as i64 - close_price as i64;

        let price_diff: i64 = if pos.is_long == 1 {
            price_diff_long
        } else {
            price_diff_short
        };

        let pnl: i64 = (pos.size_usd as i64) * price_diff / (pos.entry_price as i64);

        position.owner.from_arcis(pnl)
    }
}
