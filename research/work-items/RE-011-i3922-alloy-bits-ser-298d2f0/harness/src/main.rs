//! Independent MIT comparison probe exercising `alloy-primitives`
//! `FixedBytes<20>::deserialize` and `FixedBytes<32>::deserialize` over
//! `&mut serde_json::Deserializer<serde_json::read::StrRead>`.
//!
//! Target provenance: published crates `alloy-primitives 1.6.1`,
//! `const-hex 1.14.0`, `serde 1.0.229`, `serde_json 1.0.152`, and
//! `tikv-jemallocator 0.6.0`. No captured binary is executed.
#![forbid(unsafe_code)]

use alloy_primitives::{Address, B256, Bytes, FixedBytes, U256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hint::black_box as bb;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Build device: taking the address of `drop_in_place::<std::io::Error>` in the
/// codegen unit of `FixedBytes<N>` prevents ThinLTO from internalizing its
/// pointer parameter into a value-passed fastcc argument (which would shorten
/// each body by 6 bytes across the two call sites).
pub trait KeepIoDrop {
    fn keep();
}

impl KeepIoDrop for FixedBytes<20> {
    #[inline(never)]
    fn keep() {
        bb(std::ptr::drop_in_place::<std::io::Error> as *const ());
    }
}

impl KeepIoDrop for FixedBytes<32> {
    #[inline(never)]
    fn keep() {
        bb(std::ptr::drop_in_place::<std::io::Error> as *const ());
    }
}

#[inline(never)]
fn ex_json<T>(val: &T, s: &str, bytes: &[u8])
where
    T: serde::Serialize + serde::de::DeserializeOwned + core::fmt::Debug,
{
    let _ = bb(serde_json::to_string(val));
    let _ = bb(serde_json::to_vec(val));
    let _ = bb(serde_json::from_str::<T>(s));
    let _ = bb(serde_json::from_slice::<T>(bytes));
    let _ = bb(serde_json::from_reader::<_, T>(std::io::Cursor::new(bytes)));
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(s) {
        let _ = bb(serde_json::from_value::<T>(v));
    }
}

#[inline(never)]
fn touch(arg: &str) {
    let b = arg.as_bytes();
    <FixedBytes<20> as KeepIoDrop>::keep();
    <FixedBytes<32> as KeepIoDrop>::keep();
    let e: Box<dyn std::error::Error> = Box::new(std::io::Error::other(arg));
    let _ = bb(e);
    ex_json(&serde_json::Value::Null, arg, b);
    ex_json(&BTreeMap::from([(arg.to_string(), serde_json::Value::Null)]), arg, b);
    ex_json(&HashMap::from([(arg.to_string(), serde_json::Value::Null)]), arg, b);
    ex_json(&BTreeMap::from([(arg.to_string(), arg.to_string())]), arg, b);
    ex_json(&BTreeMap::from([(arg.to_string(), 1u64)]), arg, b);
    ex_json(&BTreeMap::from([(1u64, arg.to_string())]), arg, b);
    ex_json(&BTreeMap::from([(1u64, 2u64)]), arg, b);
    ex_json(&BTreeMap::from([(1usize, 2u64)]), arg, b);
    ex_json(&BTreeMap::from([([1u8; 20], 1u64)]), arg, b);
    ex_json(&BTreeMap::from([([1u8; 32], 1u64)]), arg, b);
    ex_json(&HashMap::from([(arg.to_string(), arg.to_string())]), arg, b);
    ex_json(&HashMap::from([(arg.to_string(), 1u64)]), arg, b);
    ex_json(&HashMap::from([(1u64, 2u64)]), arg, b);
    ex_json(&HashMap::from([([1u8; 20], 1u64)]), arg, b);
    ex_json(&BTreeSet::from([arg.to_string()]), arg, b);
    ex_json(&BTreeSet::from([1u64]), arg, b);
    ex_json(&HashSet::from([arg.to_string()]), arg, b);
    ex_json(&vec![1u8, 2, 3], arg, b);
    ex_json(&vec![1u32, 2, 3], arg, b);
    ex_json(&vec![1u64, 2, 3], arg, b);
    ex_json(&vec![1i64, 2, 3], arg, b);
    ex_json(&vec![1.5f64, 2.5], arg, b);
    ex_json(&vec![arg.to_string()], arg, b);
    ex_json(&vec![[1u8; 20]], arg, b);
    ex_json(&vec![[1u8; 32]], arg, b);
    ex_json(&Address::ZERO, arg, b);
    ex_json(&B256::ZERO, arg, b);
    ex_json(&U256::ZERO, arg, b);
    ex_json(&Bytes::new(), arg, b);
    ex_json(&FixedBytes::<20>::ZERO, arg, b);
    ex_json(&FixedBytes::<32>::ZERO, arg, b);
    let _ = bb(serde_json::from_str::<Box<serde_json::value::RawValue>>(arg));
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_else(|| "x".to_string());
    if arg == "__never__" {
        touch(&arg);
    }
}
