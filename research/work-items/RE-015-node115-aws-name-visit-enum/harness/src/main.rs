#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use rmp_serde::config::{BinaryConfig, DefaultConfig, HumanReadableConfig, StructMapConfig};
use serde::{Deserialize, Serialize};
use serde_json::ser::PrettyFormatter;
use std::collections::BTreeMap;
use std::io::BufWriter;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[repr(u8)]
pub enum Chain {
    Local = 0,
    Sandbox = 1,
    Testnet = 2,
    Mainnet = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[repr(u8)]
pub enum SpotMarkKind {
    Spot = 0,
    Mark = 1,
    ExternalPerp = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[repr(u8)]
pub enum AwsName {
    Ec = 0, DummyTokyo = 1, DummyTokyo2 = 2, GaOnchain = 3, GbOnchain = 4,
    NodeTestnet = 5, NodeTestnet2 = 6, NodeTestnet3 = 7, NodeTestnet4 = 8,
    Ea = 9, Ea2 = 10, Ea3 = 11, EaMm = 12, EaTx = 13,
    HeavyTestnet = 14, HeavyMainnet = 15, Eb = 16, Ed = 17, Ee = 18,
    SoloTestnet = 19, SoloMainnet = 20, LockerTestnet = 21, LockerMainnet = 22,
    RpcTestnet = 23, RpcSandbox = 24, RpcMainnet = 25, RpcMainnet2 = 26,
    Sa = 27, Sb = 28, Sc = 29, Sd = 30, WebSandbox = 31, SoloSandbox = 32,
    NvTestnet = 33, NvTestnet2 = 34, NvMainnet = 35, NvMainnet2 = 36, NvMainnet3 = 37,
    JoinMainnet = 38, DummyNv = 39,
    FBinSpot = 40, FBinSpot2 = 41, FBinSpot3 = 42, FBinSpot4 = 43,
    FBinSpot5 = 44, FBinSpot6 = 45, FBinSpot7 = 46, FBinSpot8 = 47,
    FBinPerp = 48, FBinPerp2 = 49,
    FOkexSpot = 50, FOkexSpot2 = 51, FOkexPerp = 52,
    FHuobiSpot = 53, FHuobiSpot2 = 54, FHuobiSpot3 = 55, FHuobiSpot4 = 56,
    FHuobiPi = 57, FHuobiPerp = 58,
    FCobSpot = 59, FKraSpot = 60, FBybitSpot = 61,
    ScratchDummy = 62, ScratchCron = 63, OBinSpot = 64, FHlPerp = 65,
    GaHlPerp = 66, GaHlPerp2 = 67, GaHlPerp3 = 68,
    GbHlPerp = 69, GbHlPerp2 = 70, GbHlPerp3 = 71,
    GcHlPerp = 72, GcHlPerp2 = 73,
    GdHlPerp = 74, GdHlPerp2 = 75,
    GsHlPerp = 76, EaHlPerp = 77, EbHlPerp = 78,
}

#[derive(Deserialize)]
struct FlatChain {
    #[serde(flatten)]
    _inner: Chain,
}

#[derive(Deserialize)]
struct WrapChain {
    _x: Chain,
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

#[inline(never)]
fn exercise_de<T: for<'de> Deserialize<'de>>(s: &str, b: &[u8], v: &serde_json::Value) {
    let _ = std::hint::black_box(serde_json::from_str::<T>(s));
    let _ = std::hint::black_box(serde_json::from_slice::<T>(b));
    let _ = std::hint::black_box(serde_json::from_value::<T>(v.clone()));
    let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b));
    let mut rd = std::io::Cursor::new(b);
    let _ = std::hint::black_box(rmp_serde::from_read::<_, T>(&mut rd));
}

fn main() {
    let s = std::env::args().nth(1).unwrap_or_default();
    let b = s.as_bytes();
    let v = serde_json::from_slice::<serde_json::Value>(b).unwrap_or(serde_json::Value::Null);
    exercise_de::<Chain>(&s, b, &v);
    exercise_de::<SpotMarkKind>(&s, b, &v);
    exercise_de::<AwsName>(&s, b, &v);
    let _ = std::hint::black_box(serde_json::from_slice::<FlatChain>(b));
    let _ = std::hint::black_box(rmp_serde::from_slice::<FlatChain>(b));
    let _ = std::hint::black_box(serde_json::from_slice::<WrapChain>(b));
    let _ = std::hint::black_box(rmp_serde::from_slice::<WrapChain>(b));
    exercise_collect_str(b.len() as u64);
    let ch = match b.len() % 4 {
        0 => Chain::Local,
        1 => Chain::Sandbox,
        2 => Chain::Testnet,
        _ => Chain::Mainnet,
    };
    exercise_ser(&ch);
}
