#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use rmp_serde::config::{BinaryConfig, DefaultConfig, HumanReadableConfig, StructMapConfig};
use serde::Serialize;
use serde_json::ser::PrettyFormatter;
use std::collections::BTreeMap;
use std::io::BufWriter;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

struct CollectStrTrigger(u64);
impl Serialize for CollectStrTrigger {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("0x{:x}", self.0))
    }
}

#[inline(never)]
fn pin_ser<T: Serialize, S: serde::Serializer>() {
    let f: fn(&T, S) -> Result<S::Ok, S::Error> = <T as Serialize>::serialize::<S>;
    std::hint::black_box(f);
}

#[inline(never)]
fn exercise_collect_str(n: u64) {
    let c = CollectStrTrigger(n);
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<&mut Vec<u8>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<Vec<u8>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter<'_>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<Vec<u8>, PrettyFormatter<'_>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<&mut BufWriter<std::fs::File>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<BufWriter<std::fs::File>>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<&mut std::fs::File>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<std::fs::File>>();
    pin_ser::<CollectStrTrigger, &mut serde_json::Serializer<&mut dyn std::io::Write>>();
    let _ = std::hint::black_box(serde_json::to_vec(&c));
    let _ = std::hint::black_box(serde_json::to_vec_pretty(&c));
}

#[inline(never)]
fn exercise_ser<T: Serialize + Ord + Clone>(val: &T) {
    pin_ser::<T, &mut serde_json::Serializer<&mut Vec<u8>>>();
    pin_ser::<T, &mut serde_json::Serializer<Vec<u8>>>();
    pin_ser::<T, &mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter<'_>>>();
    pin_ser::<T, &mut serde_json::Serializer<Vec<u8>, PrettyFormatter<'_>>>();
    pin_ser::<T, &mut serde_json::Serializer<&mut BufWriter<std::fs::File>>>();
    pin_ser::<T, &mut serde_json::Serializer<BufWriter<std::fs::File>>>();
    pin_ser::<T, &mut serde_json::Serializer<&mut std::fs::File>>();
    pin_ser::<T, &mut serde_json::Serializer<std::fs::File>>();
    pin_ser::<T, &mut serde_json::Serializer<&mut dyn std::io::Write>>();
    pin_ser::<T, serde_json::value::Serializer>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut Vec<u8>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<Vec<u8>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut Vec<u8>, StructMapConfig<DefaultConfig>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut Vec<u8>, HumanReadableConfig<DefaultConfig>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut Vec<u8>, HumanReadableConfig<StructMapConfig<DefaultConfig>>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut Vec<u8>, BinaryConfig<DefaultConfig>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut BufWriter<std::fs::File>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<BufWriter<std::fs::File>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut BufWriter<std::fs::File>, StructMapConfig<DefaultConfig>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<BufWriter<std::fs::File>, StructMapConfig<DefaultConfig>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut std::fs::File>>();
    let mut m = BTreeMap::new();
    m.insert(val.clone(), 1u8);
    let _ = std::hint::black_box(serde_json::to_vec(&m));
    let _ = std::hint::black_box(serde_json::to_vec_pretty(&m));
    let _ = std::hint::black_box(serde_json::to_value(&m));
    let _ = std::hint::black_box(rmp_serde::to_vec(&m));
    let _ = std::hint::black_box(rmp_serde::to_vec_named(&m));
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let mut widen: Vec<u64> = Vec::new();
    widen.reserve(n);
    widen.extend_from_slice(&[n as u64, 1, 2, 3]);
    std::hint::black_box(&widen);
    exercise_collect_str(n as u64);
    let v = match n % 4 {
        0 => Chain::Local,
        1 => Chain::Sandbox,
        2 => Chain::Testnet,
        _ => Chain::Mainnet,
    };
    exercise_ser(&v);
}
