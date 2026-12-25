//! Build devices (no claim about the node).
use global_constants::{AwsName, Chain};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
/// Build device: more users of the drop of io::Error (RE-008 alt-state-type-decoders io-drop-value).
pub trait DropsIoError {
    fn one<T>(&mut self, p: *mut std::io::Error);
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]);
}
pub type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
impl DropsIoError for Reader {
    #[inline(never)]
    fn one<T>(&mut self, p: *mut std::io::Error) { std::hint::black_box(size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
    #[inline(never)]
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]) { std::hint::black_box(size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
}
#[inline(never)]
pub fn io_company() {
    std::hint::black_box([<Reader as DropsIoError>::one::<u8> as *const (), <Reader as DropsIoError>::two::<u8> as *const ()]);
}

/// Build device: second users of the tree iterators' drop (RE-008 vote-rows), so BTreeMap::drop inlines.
#[inline(never)]
pub fn rows_chain(m: BTreeMap<Chain, String>) -> Vec<(Chain, String)> { m.into_iter().collect() }
#[inline(never)]
pub fn rows_aws(m: BTreeMap<AwsName, String>) -> Vec<(AwsName, String)> { m.into_iter().collect() }
#[inline(never)]
pub fn rows_ips(m: BTreeMap<String, Ipv4Addr>) -> Vec<(String, Ipv4Addr)> { m.into_iter().collect() }

/// Build devices: other users of String's reader and of RandomState::new, as the node's base crate has.
#[inline(never)]
pub fn string_reader(d: &mut Reader) -> serde_json::Result<String> { String::deserialize(d) }
#[inline(never)]
pub fn hash_a(v: Vec<(u64, u64)>) -> std::collections::HashMap<u64, u64> { v.into_iter().collect() }
#[inline(never)]
pub fn hash_b(v: Vec<(String, u64)>) -> std::collections::HashMap<String, u64> { v.into_iter().collect() }
#[inline(never)]
pub fn hash_c(v: Vec<String>) -> std::collections::HashSet<String> { v.into_iter().collect() }
#[inline(never)]
pub fn hash_d(v: Vec<(u32, String)>) -> std::collections::HashMap<u32, String> { let mut m = std::collections::HashMap::new(); for (a, b) in v { m.insert(a, b); } m }

/// Build device: another user of hashbrown's table drop, with another row size.
#[inline(never)]
pub fn table_drop(m: hashbrown::HashMap<u64, [u64; 3], std::collections::hash_map::RandomState>) { drop(m) }
#[inline(never)]
pub fn table_drop2(m: hashbrown::HashMap<u32, u32, std::collections::hash_map::RandomState>) { drop(m) }

macro_rules! keep { ($($f:literal: $($e:path),*;)*) => { pub fn keep() { io_company(); $( #[cfg(feature = $f)] std::hint::black_box(($($e as *const (),)*)); )* } } }
keep! {
    "rows": rows_chain, rows_aws, rows_ips;
    "strd": string_reader;
    "ha": hash_a; "hb": hash_b; "hc": hash_c; "hd": hash_d;
    "tl": tls::a, tls::b, tls::c;
    "ta": table_drop; "tb": table_drop2;
}

macro_rules! r10 { ($e:expr) => {{ $e;$e;$e;$e;$e;$e;$e;$e;$e;$e; }} }
macro_rules! r100 { ($e:expr) => { r10!(r10!($e)) } }
#[cfg(feature = "f0")]
pub mod fill0 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
#[cfg(feature = "f1")]
pub mod fill1 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
#[cfg(feature = "f2")]
pub mod fill2 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
#[cfg(feature = "f3")]
pub mod fill3 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
#[cfg(feature = "f4")]
pub mod fill4 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
#[cfg(feature = "f5")]
pub mod fill5 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
#[cfg(feature = "f6")]
pub mod fill6 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }
#[cfg(feature = "f7")]
pub mod fill7 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); } }

/// Build device: more std::thread::local instances.
#[cfg(feature = "tl")]
pub mod tls {
    use std::cell::{Cell, RefCell};
    thread_local! { static A: Cell<(u64, u64, u64)> = Cell::new((std::process::id() as u64, 0, 1)); static B: RefCell<Vec<u64>> = RefCell::new(vec![std::process::id() as u64]); static C: RefCell<String> = RefCell::new(format!("{}", std::process::id())); }
    #[inline(never)] pub fn a(x: u64) -> u64 { A.with(|a| { let (p, q, r) = a.get(); a.set((p + x, q ^ x, r * 3)); p ^ q ^ r }) }
    #[inline(never)] pub fn b(x: u64) -> u64 { B.with(|b| { let mut b = b.borrow_mut(); b.push(x); b.iter().sum::<u64>() }) }
    #[inline(never)] pub fn c(x: char) -> usize { C.with(|c| { let mut c = c.borrow_mut(); c.push(x); c.len() }) }
}
