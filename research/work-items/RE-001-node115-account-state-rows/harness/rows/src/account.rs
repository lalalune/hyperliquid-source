//! Account state and position rows. Fields follow the JSON order of the reporter's records; rustc chooses the layout.

/// Number compared by the sign-aware order of its bits, so that -0 and 0 differ and a NaN equals itself.
#[derive(Clone, Copy)]
pub struct Amount(pub f64);

fn order(v: f64) -> i64 {
    let bits = v.to_bits() as i64;
    if bits < 0 { !bits } else { bits | i64::MIN }
}

impl PartialEq for Amount {
    fn eq(&self, other: &Self) -> bool {
        order(self.0) == order(other.0)
    }
}

#[derive(Clone, PartialEq)]
pub struct Margin { pub account_value: Amount, pub total_ntl_pos: Amount, pub total_raw_usd: Amount, pub total_margin_used: Amount }

#[derive(Clone, PartialEq)]
pub struct Funding { pub all_time: Amount, pub since_open: Amount, pub since_change: Amount }

#[derive(Clone, PartialEq)]
pub enum Leverage { Cross { value: u32 }, Isolated { value: u32, raw_usd: Amount } }

/// A type of its own: `derive(PartialEq)` compares fields of primitive type first, the node compares this one in its place.
#[derive(Clone, PartialEq)]
pub struct MaxLeverage(pub u8);

#[derive(Clone, PartialEq)]
pub struct Position {
    pub coin: String,
    pub szi: Amount,
    pub leverage: Leverage,
    pub entry_px: Option<Amount>,
    pub position_value: Amount,
    pub unrealized_pnl: Amount,
    pub return_on_equity: Amount,
    pub liquidation_px: Option<Amount>,
    pub margin_used: Amount,
    pub max_leverage: MaxLeverage,
    pub cum_funding: Funding,
}
