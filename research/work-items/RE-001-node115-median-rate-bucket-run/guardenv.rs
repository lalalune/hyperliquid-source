//! Copied from RE-001-node115-foundation-bucket-run/guardenv.rs (observer layout, MAP), plus a
//! stand-in for the external weighted median 0x41f9720 (reached through a GOT slot). MIT.
//! Comparison layout for the two external observer calls. Opaque fields only fix offsets.
#![forbid(unsafe_code)]
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::LazyLock};
#[repr(C)]
pub struct Data {
    pub secondary: Option<f64>,
    pub state: [u64; 3],
    pub name: String,
    pub q: std::collections::VecDeque<f64>,
    pub r: Vec<f64>,
    pub counts: [u64; 2],
    pub sum: f64,
    pub maximum: f64,
    pub first: Option<node115_base::daily_liner::DailyLiner>,
    pub second: Option<node115_base::daily_liner::DailyLiner>,
    pub other: [u64; 8],
}
#[repr(C)]
pub struct Observer {
    pub data: Data,
    pub limit: u64,
    pub tail: [u64; 4],
}
pub static MAP: LazyLock<Mutex<BTreeMap<String, Observer>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));
#[inline(never)]
pub fn create(mode: u32, a: f64, name: &str) -> Observer {
    std::hint::black_box((mode, a, name));
    std::hint::black_box(Observer {
        data: Data {
            secondary: None,
            state: [0; 3],
            name: name.to_owned(),
            q: Default::default(),
            r: Default::default(),
            counts: [0; 2],
            sum: 0.0,
            maximum: 0.0,
            first: None,
            second: None,
            other: [0; 8],
        },
        limit: 1000,
        tail: [0; 4],
    })
}
#[track_caller]
#[inline(never)]
pub fn record(observer: &mut Observer, n: u64, time: f64) {
    std::hint::black_box((observer, n, time, std::panic::Location::caller()));
}

const _: () = assert!(std::mem::size_of::<Observer>() == 608);
const _: () = {
    assert!(std::mem::offset_of!(Observer, limit) == 0x238);
    assert!(std::mem::offset_of!(Data, name) == 0x28);
    assert!(std::mem::offset_of!(Data, q) == 0x40);
    assert!(std::mem::offset_of!(Data, r) == 0x60);
    assert!(std::mem::offset_of!(Data, first) == 0x98);
    assert!(std::mem::offset_of!(Data, second) == 0x148);
};

/// The (u64, u8) pair the #115 caller receives in rdx/cl and lends to 0x41f9720.
pub struct Cfg {
    pub weight: u64,
    pub mode: u8,
}
#[inline(never)]
pub fn weighted_median(cfg: &Cfg, pairs: &[([u8; 20], f64)]) -> Option<f64> {
    let v = std::hint::black_box(pairs.to_vec());
    if v.len() as u64 > cfg.weight { Some(v[0].1) } else { None }
}
