#[derive(Clone, Copy)]
pub enum Kind { Limit, Market, TakeProfitMarket, TakeProfitLimit, StopMarket, StopLimit, VaultClose, SpotDustConversion, BorrowLiquidation, TwapSlice, TrailingStopMarket(u64) }

pub fn kind_name(k: Kind) -> String {
    match k {
        Kind::Limit => "Limit".to_string(),
        Kind::Market => "Market".to_string(),
        Kind::TakeProfitMarket => "Take Profit Market".to_string(),
        Kind::TakeProfitLimit => "Take Profit Limit".to_string(),
        Kind::StopMarket => "Stop Market".to_string(),
        Kind::StopLimit => "Stop Limit".to_string(),
        Kind::VaultClose => "Vault Close".to_string(),
        Kind::SpotDustConversion => "Spot Dust Conversion".to_string(),
        Kind::BorrowLiquidation => "Borrow Liquidation".to_string(),
        Kind::TwapSlice => "Twap Slice".to_string(),
        Kind::TrailingStopMarket(_) => "Trailing Stop Market".to_string(),
    }
}
