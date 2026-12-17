//! Clean-room harness for RE-001-i3925-vaults-perp-dex-state-json (node 115, issue 3925), MIT.
//! PerpDexState and Outer are our names; the JSON keys and field layout are read from the target.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use serde::{Serialize, Serializer};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct FloatStr(pub f64);
impl Serialize for FloatStr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

#[derive(Serialize)]
pub struct AddressName {
    pub address: String,
    pub name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PerpDexState {
    pub total_vault_equity: FloatStr,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub perps_at_open_interest_cap: BTreeSet<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub leading_vaults: Vec<AddressName>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Outer {
    pub user_state: u64,
    pub perp_dex_states: Vec<PerpDexState>,
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 { return; }
    let mut set = BTreeSet::new();
    set.insert(n.to_string());
    let v = PerpDexState {
        total_vault_equity: FloatStr(n as f64),
        perps_at_open_interest_cap: set,
        leading_vaults: vec![AddressName { address: n.to_string(), name: String::new() }],
    };
    let s = serde_json::to_string(&v).unwrap();
    let b = rmp_serde::to_vec_named(&v).unwrap();
    println!("{} {}", s, b.len());
    let mut w = Vec::new();
    serde_json::to_writer(&mut w, &v).unwrap();
    let w2 = serde_json::to_vec(&v).unwrap();
    let w3 = serde_json::to_vec(&PerpDexState { total_vault_equity: FloatStr(1.5), perps_at_open_interest_cap: BTreeSet::new(), leading_vaults: Vec::new() }).unwrap();
    println!("{} {} {}", w.len(), w2.len(), w3.len());
    let k = std::hint::black_box(n);
    let mut a1: Vec<u64> = Vec::new(); a1.reserve(k); a1.push(k as u64);
    let mut a2: Vec<u32> = Vec::new(); a2.reserve(k); a2.push(k as u32);
    let mut a3: Vec<[u8; 3]> = Vec::new(); a3.reserve(k); a3.push([k as u8; 3]);
    let mut a4: Vec<u16> = Vec::new(); a4.reserve(k); a4.push(k as u16);
    println!("{} {} {} {}", a1.len(), a2.len(), a3.len(), a4.len());
    let o = Outer { user_state: 3, perp_dex_states: vec![v] };
    println!("{}", serde_json::to_string(&o).unwrap());
    let mut ww = Vec::new();
    serde_json::to_writer(&mut ww, &o).unwrap();
    let e = FloatStr(n as f64 / 3.0);
    println!("{}", serde_json::to_string(&e).unwrap());
}
