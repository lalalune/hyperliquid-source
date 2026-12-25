//! Smaller records of the exchange state: accounts, perpetual assets, reserves and builder fees.
use super::*;

#[derive(De, Clone, Copy)] pub struct Decibps(pub u64);
/// Open-interest and transfer limits of one deployed perpetual dex.
#[derive(Clone, De)] pub struct Hip3Limits { pub total_oi_cap2: u64, pub oi_sz_cap_per_perp: u64, pub max_transfer_ntl2: u64, pub max_under_initial_margin_transfer_ntl2: u64, pub daily_px_range: std::num::NonZeroU64, pub max_n_users_with_positions: u64 }
#[derive(Clone, De)] #[serde(rename_all = "camelCase")] pub struct TokenSpec { pub name: String, pub sz_decimals: u8, pub wei_decimals: u8 }
#[derive(Clone, De)] pub struct DestinationAndUsd { pub destination: Address, pub usd: u64 }
#[derive(Clone, De)] pub struct ReserveAccumulator { pub spot: u64, pub order_ntl: Ntl, pub max_px: f64, pub ema: small::DeterministicEma }
#[derive(Clone, De)] pub struct SubAccount { #[serde(rename = "n", alias = "name")] pub n: String, #[serde(rename = "s", alias = "sub_account_user")] pub s: User, #[serde(rename = "m", alias = "master")] pub m: User }
/// Fee share of one additional builder.
#[derive(Clone, De)] #[serde(deny_unknown_fields)] pub struct BuilderShare { pub b: User, pub s: Decibps }
#[derive(Clone, De)] #[serde(deny_unknown_fields)] pub struct OrderBuilderInfo { pub b: Address, pub f: Decibps, #[serde(default)] pub s: Vec<BuilderShare> }
pub fn run(b: &[u8]) {
    use_it::<Hip3Limits>(b); use_it::<Option<Hip3Limits>>(b); use_it::<TokenSpec>(b); use_it::<Option<TokenSpec>>(b);
    use_it::<DestinationAndUsd>(b); use_it::<Option<DestinationAndUsd>>(b); use_it::<ReserveAccumulator>(b); use_it::<Option<ReserveAccumulator>>(b);
    use_it::<SubAccount>(b); use_it::<Option<SubAccount>>(b); use_it::<BuilderShare>(b); use_it::<Option<BuilderShare>>(b);
    use_it::<Vec<BuilderShare>>(b); use_it::<OrderBuilderInfo>(b); use_it::<Option<OrderBuilderInfo>>(b);
}
