// MIT. Clean-room harness for a node 115 vault-adjacent serde_json unit enum (issue 3925).
#![forbid(unsafe_code)]
use serde::Serialize;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Three-variant unit enum; the target writes the one-character names "e", "x", "d" for tags 0, 1, 2.
#[derive(Serialize, Clone, Copy)]
pub enum M {
    #[serde(rename = "e")]
    E,
    #[serde(rename = "x")]
    X,
    #[serde(rename = "d")]
    D,
}

#[derive(Serialize)]
pub struct Cfg {
    pub m: M,
    pub half_life: f64,
    pub max_slippage: f64,
    pub max_n_depositors: u64,
}

#[derive(Serialize)]
pub struct Other {
    pub name: String,
    pub desc: String,
    pub tags: Vec<String>,
    pub kv: std::collections::BTreeMap<String, u64>,
    pub opt: Option<String>,
    pub when: Disp,
}

pub struct Disp(pub u64);
impl Serialize for Disp {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) }
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 { return; }
    let k = std::hint::black_box(n);
    let mut a1: Vec<u64> = Vec::new(); a1.reserve(k); a1.push(k as u64);
    let mut a2: Vec<u32> = Vec::new(); a2.reserve(k); a2.push(k as u32);
    let mut a3: Vec<[u8; 3]> = Vec::new(); a3.reserve(k); a3.push([k as u8; 3]);
    let mut a4: Vec<u16> = Vec::new(); a4.reserve(k); a4.push(k as u16);
    println!("{} {} {} {}", a1.len(), a2.len(), a3.len(), a4.len());
    let m = match k % 3 { 0 => M::E, 1 => M::X, _ => M::D };
    let c = Cfg { m, half_life: k as f64, max_slippage: 0.5, max_n_depositors: k as u64 };
    let v = serde_json::to_vec(&c).unwrap();
    let w = serde_json::to_vec(&vec![m; k]).unwrap();
    let o = Other { name: k.to_string(), desc: format!("d{}", k), tags: vec![k.to_string(); k], kv: (0..k).map(|i| (i.to_string(), i as u64)).collect(), opt: Some(k.to_string()), when: Disp(k as u64) };
    let x = serde_json::to_vec(&o).unwrap();
    println!("{} {} {}", v.len(), w.len(), x.len());
}
