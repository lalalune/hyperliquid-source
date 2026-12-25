use super::*;
#[derive(De)] #[serde(deny_unknown_fields)] pub struct GasAuctionChangeParams { pub d: Option<Un<NonZeroU64>>, pub s: Option<Un<u64>>, #[serde(default)] pub i: Option<Un<NonZeroU64>>, pub m: Un<u64> }
#[derive(De)] pub enum GasAuctionChange { D, E(GasAuctionChangeParams) }
#[derive(De)] pub enum Name { H, R, S }
#[derive(De)] pub enum Action { F(Name, T), Q(Un<u64>), M(Name, bool) }
pub type T = GasAuctionChange;
pub fn run(b: &[u8]) { use_it::<Action>(b); use_it::<Option<Action>>(b); }
