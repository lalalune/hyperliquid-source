// MIT. Aqav2TokenInfo pretty JSON writer probe for node #115. The pretty JSON company is the harness of
// RE-011-node115-evm-json-pretty-22eab20 (structs F0..F59, L1ToEvm*, grow); module hx (H256/H512/H128 fields) adds users of
// impl-serde serialize_raw; module aq is the Aqav2TokenInfo model of RE-002-i3929-p12-aqav2-record-rmp. See README.
use prims::H160;
use prims::U256;
use serde::Serialize;
use std::collections::BTreeMap;

pub mod evm {
    use prims::H160;
    use prims::U256;
    use serde::Serialize;

    #[derive(Serialize)]
    pub struct L1ToEvmNative {
        pub wei: U256,
        pub user: H160,
    }

    #[derive(Serialize)]
    pub struct SendToEvmData {
        pub a: [u64; 8],
        pub b: [u64; 3],
    }

    #[derive(Serialize)]
    pub struct L1ToEvmErc20 {
        pub token: u64,
        pub system_address: H160,
        pub contract: H160,
        pub wei: U256,
        pub user: H160,
        pub send_to_evm_data: SendToEvmData,
    }
}
use evm::{L1ToEvmErc20, L1ToEvmNative};

pub struct Disp(pub u64);
impl Serialize for Disp {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) }
}

#[derive(Serialize)]
pub struct F0 { pub fld0_0: bool, pub fld0_1: Option<H160>, pub fld0_2: Vec<u64>, pub fld0_3: Option<H160>, pub fld0_4: Option<H160> }
#[derive(Serialize)]
pub struct F1 { pub fld1_0: Vec<String>, pub fld1_1: u64, pub fld1_2: Disp, pub fld1_3: F0, pub fld1_4: U256, pub fld1_5: i64 }
#[derive(Serialize)]
pub struct F2 { pub fld2_0: H160 }
#[derive(Serialize)]
pub struct F3 { pub fld3_0: Vec<u64> }
#[derive(Serialize)]
pub struct F4 { pub fld4_0: Disp, pub fld4_1: F0, pub fld4_2: U256, pub fld4_3: Disp }
#[derive(Serialize)]
pub struct F5 { pub fld5_0: Option<u64> }
#[derive(Serialize)]
pub struct F6 { pub fld6_0: Vec<String>, pub fld6_1: Vec<u64>, pub fld6_2: F1, pub fld6_3: Vec<u64> }
#[derive(Serialize)]
pub struct F7 { pub fld7_0: H160, pub fld7_1: bool, pub fld7_2: F4, pub fld7_3: bool, pub fld7_4: bool, pub fld7_5: u64, pub fld7_6: u64 }
#[derive(Serialize)]
pub struct F8 { pub fld8_0: Option<u64>, pub fld8_1: Vec<u64> }
#[derive(Serialize)]
pub struct F9 { pub fld9_0: Vec<u64>, pub fld9_1: u32, pub fld9_2: i64, pub fld9_3: Option<u64>, pub fld9_4: Option<u64>, pub fld9_5: Vec<u64>, pub fld9_6: Option<u64> }
#[derive(Serialize)]
pub struct F10 { pub fld10_0: u32, pub fld10_1: u64, pub fld10_2: Option<H160>, pub fld10_3: F6 }
#[derive(Serialize)]
pub struct F11 { pub fld11_0: bool, pub fld11_1: Vec<String> }
#[derive(Serialize)]
pub struct F12 { pub fld12_0: i64 }
#[derive(Serialize)]
pub struct F13 { pub fld13_0: u64, pub fld13_1: i64, pub fld13_2: H160 }
#[derive(Serialize)]
pub struct F14 { pub fld14_0: Option<H160>, pub fld14_1: u32, pub fld14_2: F12 }
#[derive(Serialize)]
pub struct F15 { pub fld15_0: i64, pub fld15_1: Vec<u64>, pub fld15_2: F13, pub fld15_3: F13, pub fld15_4: Vec<u64>, pub fld15_5: String }
#[derive(Serialize)]
pub struct F16 { pub fld16_0: u64, pub fld16_1: Option<H160>, pub fld16_2: F11 }
#[derive(Serialize)]
pub struct F17 { pub fld17_0: F13 }
#[derive(Serialize)]
pub struct F18 { pub fld18_0: F13, pub fld18_1: u64, pub fld18_2: F15 }
#[derive(Serialize)]
pub struct F19 { pub fld19_0: Vec<u64> }
#[derive(Serialize)]
pub struct F20 { pub fld20_0: Option<u64>, pub fld20_1: U256, pub fld20_2: Disp, pub fld20_3: F17, pub fld20_4: Option<H160> }
#[derive(Serialize)]
pub struct F21 { pub fld21_0: Option<H160>, pub fld21_1: F20, pub fld21_2: Vec<String>, pub fld21_3: F18, pub fld21_4: U256 }
#[derive(Serialize)]
pub struct F22 { pub fld22_0: Option<H160>, pub fld22_1: u32, pub fld22_2: String, pub fld22_3: F18, pub fld22_4: H160 }
#[derive(Serialize)]
pub struct F23 { pub fld23_0: i64, pub fld23_1: F22 }
#[derive(Serialize)]
pub struct F24 { pub fld24_0: Option<H160>, pub fld24_1: bool, pub fld24_2: i64, pub fld24_3: Vec<String>, pub fld24_4: H160 }
#[derive(Serialize)]
pub struct F25 { pub fld25_0: i64, pub fld25_1: u32, pub fld25_2: Vec<u64> }
#[derive(Serialize)]
pub struct F26 { pub fld26_0: H160, pub fld26_1: bool, pub fld26_2: u32, pub fld26_3: F24, pub fld26_4: Vec<u64>, pub fld26_5: String, pub fld26_6: H160 }
#[derive(Serialize)]
pub struct F27 { pub fld27_0: F22, pub fld27_1: String, pub fld27_2: Disp, pub fld27_3: Option<H160>, pub fld27_4: Vec<String> }
#[derive(Serialize)]
pub struct F28 { pub fld28_0: F24, pub fld28_1: bool, pub fld28_2: String, pub fld28_3: String }
#[derive(Serialize)]
pub struct F29 { pub fld29_0: F27, pub fld29_1: i64, pub fld29_2: Option<u64>, pub fld29_3: bool, pub fld29_4: bool, pub fld29_5: F25, pub fld29_6: U256 }
#[derive(Serialize)]
pub struct F30 { pub fld30_0: F26, pub fld30_1: Option<H160> }
#[derive(Serialize)]
pub struct F31 { pub fld31_0: String, pub fld31_1: F27 }
#[derive(Serialize)]
pub struct F32 { pub fld32_0: bool, pub fld32_1: F29, pub fld32_2: Vec<u64> }
#[derive(Serialize)]
pub struct F33 { pub fld33_0: F30, pub fld33_1: F31, pub fld33_2: i64, pub fld33_3: F31, pub fld33_4: Vec<String> }
#[derive(Serialize)]
pub struct F34 { pub fld34_0: F32, pub fld34_1: F29, pub fld34_2: bool }
#[derive(Serialize)]
pub struct F35 { pub fld35_0: F30 }
#[derive(Serialize)]
pub struct F36 { pub fld36_0: Vec<u64>, pub fld36_1: F34, pub fld36_2: i64, pub fld36_3: Vec<u64>, pub fld36_4: H160, pub fld36_5: F34, pub fld36_6: Vec<String> }
#[derive(Serialize)]
pub struct F37 { pub fld37_0: F36, pub fld37_1: Option<H160>, pub fld37_2: H160, pub fld37_3: Option<H160>, pub fld37_4: String }
#[derive(Serialize)]
pub struct F38 { pub fld38_0: u32, pub fld38_1: Option<H160>, pub fld38_2: Vec<String>, pub fld38_3: F36, pub fld38_4: Vec<String>, pub fld38_5: u32, pub fld38_6: i64 }
#[derive(Serialize)]
pub struct F39 { pub fld39_0: Vec<u64>, pub fld39_1: u64, pub fld39_2: F37, pub fld39_3: Vec<String>, pub fld39_4: i64, pub fld39_5: Vec<String> }
#[derive(Serialize)]
pub struct F40 { pub fld40_0: u32, pub fld40_1: F39, pub fld40_2: Option<H160>, pub fld40_3: Option<H160> }
#[derive(Serialize)]
pub struct F41 { pub fld41_0: Option<H160>, pub fld41_1: F37, pub fld41_2: Option<H160> }
#[derive(Serialize)]
pub struct F42 { pub fld42_0: Vec<u64>, pub fld42_1: F39, pub fld42_2: Option<H160>, pub fld42_3: i64, pub fld42_4: F41, pub fld42_5: bool, pub fld42_6: F41 }
#[derive(Serialize)]
pub struct F43 { pub fld43_0: Option<u64>, pub fld43_1: Option<H160> }
#[derive(Serialize)]
pub struct F44 { pub fld44_0: F42, pub fld44_1: u32, pub fld44_2: H160, pub fld44_3: F40, pub fld44_4: Vec<u64>, pub fld44_5: F43, pub fld44_6: F40 }
#[derive(Serialize)]
pub struct F45 { pub fld45_0: Vec<String>, pub fld45_1: u64, pub fld45_2: Option<u64> }
#[derive(Serialize)]
pub struct F46 { pub fld46_0: F43, pub fld46_1: Vec<u64> }
#[derive(Serialize)]
pub struct F47 { pub fld47_0: Vec<u64>, pub fld47_1: String }
#[derive(Serialize)]
pub struct F48 { pub fld48_0: Disp, pub fld48_1: Vec<u64>, pub fld48_2: String, pub fld48_3: bool }
#[derive(Serialize)]
pub struct F49 { pub fld49_0: i64 }
#[derive(Serialize)]
pub struct F50 { pub fld50_0: F48, pub fld50_1: Option<u64> }
#[derive(Serialize)]
pub struct F51 { pub fld51_0: String, pub fld51_1: F47, pub fld51_2: F48, pub fld51_3: Option<H160>, pub fld51_4: F46 }
#[derive(Serialize)]
pub struct F52 { pub fld52_0: H160, pub fld52_1: Option<u64>, pub fld52_2: Disp, pub fld52_3: Option<H160>, pub fld52_4: u64, pub fld52_5: Option<H160> }
#[derive(Serialize)]
pub struct F53 { pub fld53_0: Vec<String>, pub fld53_1: F49, pub fld53_2: U256, pub fld53_3: Option<H160> }
#[derive(Serialize)]
pub struct F54 { pub fld54_0: u32 }
#[derive(Serialize)]
pub struct F55 { pub fld55_0: u32 }
#[derive(Serialize)]
pub struct F56 { pub fld56_0: F55, pub fld56_1: i64, pub fld56_2: u32, pub fld56_3: Option<H160>, pub fld56_4: bool }
#[derive(Serialize)]
pub struct F57 { pub fld57_0: F53, pub fld57_1: Option<H160>, pub fld57_2: F54, pub fld57_3: bool }
#[derive(Serialize)]
pub struct F58 { pub fld58_0: F53, pub fld58_1: F56 }
#[derive(Serialize)]
pub struct F59 { pub fld59_0: bool, pub fld59_1: H160 }

pub mod hx {
    use serde::Serialize;
    #[derive(Serialize)]
    pub struct K0 { pub k0a: primitive_types::H256, pub k0b: u64 }
    #[derive(Serialize)]
    pub struct K1 { pub k1a: primitive_types::H512, pub k1b: primitive_types::H256 }
    #[derive(Serialize)]
    pub struct K2 { pub k2a: primitive_types::H128, pub k2b: bool }
}
pub mod aq {
    use serde::Serialize;
mod maps {
    #![forbid(unsafe_code)]
    use serde::{Serialize, Serializer};
    use std::collections::{BTreeMap, VecDeque};

    pub enum L1Map<K, V> {
        Ring(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
    }

    pub enum Either<L, R> {
        Left(L),
        Right(R),
    }

    impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
        type Item = L::Item;
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Left(l) => l.next(),
                Self::Right(r) => r.next(),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Left(l) => l.size_hint(),
                Self::Right(r) => r.size_hint(),
            }
        }
    }

    pub struct Rows<I>(I);
    impl<I: Iterator> Iterator for Rows<I> {
        type Item = I::Item;
        fn next(&mut self) -> Option<Self::Item> {
            self.0.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.0.size_hint()
        }
    }

    impl<K, V> L1Map<K, V> {
        #[inline]
        pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
            Rows(match self {
                Self::Ring(rows) => Either::Left(rows.iter().map(|(k, v)| (k, v))),
                Self::Tree(rows) => Either::Right(rows.iter()),
            })
        }
    }

    impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
        #[inline]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(self.iter())
        }
    }
}
use maps::L1Map;
type Map<V> = L1Map<i32, V>;
#[derive(Serialize)]
pub struct History {
    s: u64,
    r: f64,
    i: u64,
    a: bool,
}
#[derive(Serialize)]
pub struct Info {
    tes: primitive_types::H160,
    trs: primitive_types::H160,
    tea: alloy_primitives::Address,
    erc: alloy_primitives::Address,
    ie: bool,
    wo: Map<u64>,
    ts: u64,
    h: Map<History>,
}
}
#[derive(Serialize)]
pub enum Ev { A(u64), B { x: u64, y: u64 } }
#[derive(Serialize)]
pub struct All { pub ev: Vec<Ev>, pub aq: Vec<aq::Info>, pub k0: Vec<hx::K0>, pub k1: Vec<hx::K1>, pub k2: Vec<hx::K2>, pub n: Vec<L1ToEvmNative>, pub e: Vec<L1ToEvmErc20>, pub f0: Vec<F0>, pub f1: Vec<F1>, pub f2: Vec<F2>, pub f3: Vec<F3>, pub f4: Vec<F4>, pub f5: Vec<F5>, pub f6: Vec<F6>, pub f7: Vec<F7>, pub f8: Vec<F8>, pub f9: Vec<F9>, pub f10: Vec<F10>, pub f11: Vec<F11>, pub f12: Vec<F12>, pub f13: Vec<F13>, pub f14: Vec<F14>, pub f15: Vec<F15>, pub f16: Vec<F16>, pub f17: Vec<F17>, pub f18: Vec<F18>, pub f19: Vec<F19>, pub f20: Vec<F20>, pub f21: Vec<F21>, pub f22: Vec<F22>, pub f23: Vec<F23>, pub f24: Vec<F24>, pub f25: Vec<F25>, pub f26: Vec<F26>, pub f27: Vec<F27>, pub f28: Vec<F28>, pub f29: Vec<F29>, pub f30: Vec<F30>, pub f31: Vec<F31>, pub f32: Vec<F32>, pub f33: Vec<F33>, pub f34: Vec<F34>, pub f35: Vec<F35>, pub f36: Vec<F36>, pub f37: Vec<F37>, pub f38: Vec<F38>, pub f39: Vec<F39>, pub f40: Vec<F40>, pub f41: Vec<F41>, pub f42: Vec<F42>, pub f43: Vec<F43>, pub f44: Vec<F44>, pub f45: Vec<F45>, pub f46: Vec<F46>, pub f47: Vec<F47>, pub f48: Vec<F48>, pub f49: Vec<F49>, pub f50: Vec<F50>, pub f51: Vec<F51>, pub f52: Vec<F52>, pub f53: Vec<F53>, pub f54: Vec<F54>, pub f55: Vec<F55>, pub f56: Vec<F56>, pub f57: Vec<F57>, pub f58: Vec<F58>, pub f59: Vec<F59>, pub hd: Vec<alloy_consensus::Header> }

#[inline(never)]
pub fn dump(m: &BTreeMap<String, All>) -> Vec<u8> {
    serde_json::to_vec_pretty(m).unwrap()
}

macro_rules! grow { ($($m:ident $t:ty),*) => { $(pub mod $m {
    #[inline(never)]
    pub fn push(v: &mut Vec<$t>, x: $t) { v.push(x); v.reserve(std::hint::black_box(3)); }
})* } }
mod grow { grow!(b1 u8, b2 u16, b4 u32, b8 u64, b16 [u64; 2], b24 [u64; 3], b32 [u64; 4]); }
pub fn grow_all() {
    grow::b1::push(std::hint::black_box(&mut vec![]), 1);
    grow::b2::push(std::hint::black_box(&mut vec![]), 1);
    grow::b4::push(std::hint::black_box(&mut vec![]), 1);
    grow::b8::push(std::hint::black_box(&mut vec![]), 1);
    grow::b16::push(std::hint::black_box(&mut vec![]), [1; 2]);
    grow::b24::push(std::hint::black_box(&mut vec![]), [1; 3]);
    grow::b32::push(std::hint::black_box(&mut vec![]), [1; 4]);
}
#[used]
static KEEP: fn() = grow_all;

fn main() {
    let m: BTreeMap<String, All> = BTreeMap::new();
    let v = dump(&m);
    println!("{}", v.len());
}
