//! Observer cell of base/src/bucket_guard.rs: layout only (sizes and offsets from RE-001-node115-foundation-bucket-run).
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::LazyLock};
#[repr(C)]
pub struct Observer { pub secondary: Option<f64>, a: [u64; 3], pub name: String, b: [u64; 63], pub limit: u64, c: [u64; 4] }
const _: () = assert!(std::mem::size_of::<Observer>() == 608 && std::mem::offset_of!(Observer, limit) == 0x238);
pub static MAP: LazyLock<Mutex<BTreeMap<String, Observer>>> = LazyLock::new(|| Mutex::new(BTreeMap::new()));
#[inline(never)]
pub fn create(mode: u32, a: f64, name: &str) -> Observer {
    std::hint::black_box((mode, a, name));
    std::hint::black_box(Observer { secondary: None, a: [0; 3], name: name.to_owned(), b: [0; 63], limit: 1000, c: [0; 4] })
}
#[track_caller]
#[inline(never)]
pub fn record(observer: &mut Observer, n: u64, time: f64) {
    std::hint::black_box((observer, n, time, std::panic::Location::caller()));
}
