//! Smaller records of the exchange state: accounts, perpetual assets, reserves and builder fees.
use super::*;

#[derive(Clone, Copy)] pub struct Decibps(pub u64);
/// Open-interest and transfer limits of one deployed perpetual dex.
#[derive(Clone)] pub struct Hip3Limits { pub total_oi_cap2: u64, pub oi_sz_cap_per_perp: u64, pub max_transfer_ntl2: u64, pub max_under_initial_margin_transfer_ntl2: u64, pub daily_px_range: std::num::NonZeroU64, pub max_n_users_with_positions: u64 }
#[derive(Clone)] pub struct TokenSpec { pub name: String, pub sz_decimals: u8, pub wei_decimals: u8 }
#[derive(Clone)] pub struct ReserveAccumulator { pub spot: u64, pub order_ntl: Ntl, pub max_px: f64, pub ema: small::DeterministicEma }
#[derive(Clone)] pub struct SubAccount { pub n: String, pub s: User, pub m: User }
/// Fee share of one additional builder.
#[derive(Clone)] pub struct BuilderShare { pub b: User, pub s: Decibps }
#[derive(Clone)] pub struct OrderBuilderInfo { pub b: Address, pub f: Decibps, pub s: Vec<BuilderShare> }
