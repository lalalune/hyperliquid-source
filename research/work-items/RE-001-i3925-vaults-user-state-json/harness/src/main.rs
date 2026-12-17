// MIT. Clean-room harness for node 115 VaultUserState serializers (issue 3925).
#![forbid(unsafe_code)]
use serde::Serialize;
use vlt::time::Time;
use vlt::H160;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod own {
use serde::Serialize;
#[derive(Serialize)]
pub struct FollowerOwnership { pub f: f64, pub b: u64 }
}
pub use own::*;
pub mod vus {
use serde::Serialize;
use crate::own::*; use crate::Time;
#[derive(Serialize)]
pub struct VaultUserState {
    #[serde(rename = "o")]
    pub ownership: FollowerOwnership,
    #[serde(rename = "n")]
    pub net_ledger_change: i64,
    #[serde(rename = "v")]
    pub vault_entry_time: Time,
    #[serde(rename = "l")]
    pub last_deposit_time: Time,
}
}
pub use vus::*;
#[derive(Serialize)]
pub struct SubAccount {
    #[serde(rename = "n")]
    pub name: String,
    #[serde(rename = "s")]
    pub sub_account_user: H160,
    #[serde(rename = "m")]
    pub master: H160,
}

fn extra(k: usize) {
    let t = |i: usize| Time(chrono::DateTime::from_timestamp(i as i64, 7).unwrap().naive_utc());
    let v: Vec<VaultUserState> = (0..k).map(|i| VaultUserState { ownership: FollowerOwnership { f: i as f64, b: i as u64 }, net_ledger_change: -(i as i64), vault_entry_time: t(i), last_deposit_time: t(i + 1) }).collect();
    let w: Vec<SubAccount> = (0..k).map(|i| SubAccount { name: i.to_string(), sub_account_user: H160::repeat_byte(i as u8), master: H160::repeat_byte(3) }).collect();
    println!("{} {}", rmp_serde::to_vec_named(&v).unwrap().len(), rmp_serde::to_vec(&v).unwrap().len());
    println!("{} {}", rmp_serde::to_vec_named(&w).unwrap().len(), rmp_serde::to_vec(&w).unwrap().len());
    println!("{} {}", serde_json::to_string_pretty(&v).unwrap(), serde_json::to_string_pretty(&w).unwrap());
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 { return; }
    let k = std::hint::black_box(n); extra(k); vlt::run(k);
}
