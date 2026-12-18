#![forbid(unsafe_code)]
//! MIT. Clean-room unit-variant enum JSON decoders for node 115 (issue 3925).
use serde::Deserialize;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize, Debug, Clone, Copy)]
pub enum LiquidatorMode { #[serde(rename = "e")] Enable, #[serde(rename = "x")] Exclude, #[serde(rename = "d")] Disable }
#[derive(Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Hip3CrossMarginTradingMode { Disabled, ReduceOnly, Enabled }
#[derive(Deserialize, Debug, Clone, Copy)]
pub enum ReferenceOracleMode { #[serde(rename = "e")] Enable, #[serde(rename = "a")] Auto, #[serde(rename = "d")] Disable }
#[derive(Deserialize, Debug, Clone, Copy)]
pub enum OracleKind { Spot, Mark, ExternalPerp }
#[derive(Deserialize, Debug)]
pub struct P { #[serde(rename = "m", alias = "mode", default)] pub mode: Option<LiquidatorMode>, #[serde(default)] pub max_slippage: f64 }
#[derive(Deserialize, Debug)]
pub struct Q { pub m: Option<LiquidatorMode>, pub h: Option<Hip3CrossMarginTradingMode>, pub r: Option<ReferenceOracleMode> }
#[derive(Deserialize, Debug)]
pub enum K { #[serde(rename = "p")] Perp(u32, OracleKind), #[serde(rename = "o")] Other(OracleKind) }
#[derive(Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Hip3StarSubDeployerVariant { ModifyApproval, ModifyBackstopLiquidatorApproval, SetReduceOnly, Cancel, CancelAll, Order, SendAsset, SetOracle }
#[derive(Deserialize, Debug)]
pub struct Z { pub v: Hip3StarSubDeployerVariant, pub w: Option<Hip3StarSubDeployerVariant> }
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let p: P = serde_json::from_str(&a[1]).unwrap();
    let q: Q = serde_json::from_str(&a[2]).unwrap();
    let r: Option<LiquidatorMode> = serde_json::from_str(&a[3]).unwrap();
    let s: Option<Hip3CrossMarginTradingMode> = serde_json::from_str(&a[4]).unwrap();
    let t: Option<ReferenceOracleMode> = serde_json::from_str(&a[5]).unwrap();
    let k: K = serde_json::from_str(&a[6]).unwrap();
    let z: Z = serde_json::from_str(&a[7]).unwrap(); println!("{:?}", z);
    println!("{:?} {:?} {:?} {:?} {:?} {:?}", p, q, r, s, t, k);
}
