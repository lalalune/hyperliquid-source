//! Smaller records of the exchange state: accounts, perpetual assets, reserves and builder fees.
use super::*;

#[derive(Ser, Clone, Copy, PartialEq)] pub struct Decibps(pub u64);
/// Open-interest and transfer limits of one deployed perpetual dex.
#[derive(Ser, PartialEq)] pub struct Hip3Limits { pub total_oi_cap2: u64, pub oi_sz_cap_per_perp: u64, pub max_transfer_ntl2: u64, pub max_under_initial_margin_transfer_ntl2: u64, pub daily_px_range: std::num::NonZeroU64, pub max_n_users_with_positions: u64 }
#[derive(Ser, PartialEq)] #[serde(rename_all = "camelCase")] pub struct TokenSpec { pub name: String, pub sz_decimals: u8, pub wei_decimals: u8 }
#[derive(Ser, PartialEq)] pub struct DestinationAndUsd { pub destination: Address, pub usd: u64 }
#[derive(Ser, PartialEq)] pub struct ReserveAccumulator { pub spot: u64, pub order_ntl: Ntl, pub max_px: f64, pub ema: small::DeterministicEma }
#[derive(Ser, PartialEq)] pub struct SubAccount { #[serde(rename = "n")] pub n: String, #[serde(rename = "s")] pub s: User, #[serde(rename = "m")] pub m: User }
/// Fee share of one additional builder.
#[derive(Ser, PartialEq, Clone)]  pub struct BuilderShare { pub b: User, pub s: Decibps }
#[derive(Ser, PartialEq, Clone)]  pub struct OrderBuilderInfo { pub b: Address, pub f: Decibps, #[serde(skip_serializing_if = "is_default")] pub s: Vec<BuilderShare> }
pub fn run() {
    all::<Hip3Limits>();
    all::<TokenSpec>();
    all::<DestinationAndUsd>();
    all::<ReserveAccumulator>();
    all::<SubAccount>();
    all::<BuilderShare>();
    all::<Vec<BuilderShare>>();
    all::<OrderBuilderInfo>();
}
