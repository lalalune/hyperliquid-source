#![forbid(unsafe_code)]
//! Clean-room Rust 1.95.0 reconstruction of 35 first-party Node #115 `abci` (#3923)
//! `rmp_serde::encode::Compound::serialize_field` FDEs (+11,230 B, 0 non-reloc diffs).

use serde::ser::SerializeStruct;
use serde::Serialize;
use std::num::{NonZeroU32, NonZeroU64};

// 333 B x 8: Compound::serialize_field::<Option<Newtype(u64)>> for 5 constant field keys
#[derive(Serialize)]
pub struct NMrb(pub u64);
#[derive(Serialize)]
pub struct NRes(pub u64);
#[derive(Serialize)]
pub struct NHlp(pub u64);
#[derive(Serialize)]
pub struct NFrz(pub u64);
#[derive(Serialize)]
pub struct NTok(pub u64);

// 125 B x 2: Newtype(f64) with constant 3-byte field key length
#[derive(Serialize)]
pub struct NF64(pub f64);

// 138 B x 1: Newtype(u64) with constant 22-byte field key length
#[derive(Serialize)]
pub struct NU64L22(pub u64);

// 93 B x 2 & 339 B x 2: Time newtype struct with NonZeroU32 niche at offset +0
pub struct TimeInner {
    pub nz: NonZeroU32,
    pub a: u32,
    pub b: u32,
}
impl Serialize for TimeInner {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("TimeInner", 3)?;
        st.serialize_field("a", &self.nz.get())?;
        st.serialize_field("b", &self.a)?;
        st.serialize_field("c", &self.b)?;
        st.end()
    }
}
#[derive(Serialize)]
pub struct Time(pub TimeInner);

// 304 B x 2: Option<NicheU32Eq2> dynamic key (2-variant u32-tagged enum -> niche 2 at +0)
#[derive(Serialize)]
#[repr(u32)]
pub enum NicheU32Eq2 {
    A {
        a: u64,
        b: u64,
        c: String,
        d: String,
        e: Vec<u64>,
    },
    B {
        x: u64,
        y: u64,
        z: String,
        w: String,
        v: Vec<u64>,
    },
}

// 316 B x 2: Option<NicheBoolAt8Col> constant key "i" (bool niche 2 at +8, collect_seq tail-call)
#[repr(C)]
pub struct NicheBoolAt8Col {
    pub a: u64,
    pub flag: bool,
    pub pad: [u64; 3],
}
impl Serialize for NicheBoolAt8Col {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.pad.iter())
    }
}

// 325 B x 2: Option<NicheU64At0> constant key "eebl" (NonZeroU64 niche 0 at +0)
#[repr(C)]
pub struct NicheU64At0 {
    pub nz: NonZeroU64,
    pub pad: [u64; 3],
}
impl Serialize for NicheU64At0 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("NicheU64At0", 2)?;
        st.serialize_field("a", &self.nz.get())?;
        st.serialize_field("b", &self.pad[0])?;
        st.end()
    }
}

// 328 B x 1: Option<Address> constant key "pmi" (newtype struct, no niche -> byte tag == 1)
pub struct AddrInner(pub [u8; 20]);
impl Serialize for AddrInner {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("AddrInner", 3)?;
        st.serialize_field("a", &self.0[0])?;
        st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[2])?;
        st.end()
    }
}
#[derive(Serialize)]
pub struct Address(pub AddrInner);

// 272 B x 2: StakeDiscountTiers { tiers: Vec<TierElem> }, key "stake_discount_tiers"
#[derive(Serialize)]
pub struct TierElem {
    pub a: u64,
    pub b: u64,
    pub c: String,
    pub d: String,
}
#[derive(Serialize)]
pub struct StakeDiscountTiers {
    pub tiers: Vec<TierElem>,
}

// 407 B x 2: RField externally-tagged enum { B, C { i: u64, a: u64 } }, key "r"
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
#[repr(u32)]
pub enum RField {
    B,
    C { i: u64, a: u64 },
}

// 431 B x 2: 3-field struct { mempool, bucket_guard, latest_block } with dynamic key
pub struct OutMempool {
    pub p: [u64; 5],
}
impl Serialize for OutMempool {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("OutMempool", 5)?;
        st.serialize_field("a", &self.p[0])?;
        st.serialize_field("b", &self.p[1])?;
        st.serialize_field("c", &self.p[2])?;
        st.serialize_field("d", &self.p[3])?;
        st.serialize_field("e", &self.p[4])?;
        st.end()
    }
}
pub struct OutBucket {
    pub p: [u64; 5],
}
impl Serialize for OutBucket {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("OutBucket", 5)?;
        st.serialize_field("a", &self.p[0])?;
        st.serialize_field("b", &self.p[1])?;
        st.serialize_field("c", &self.p[2])?;
        st.serialize_field("d", &self.p[3])?;
        st.serialize_field("e", &self.p[4])?;
        st.end()
    }
}
#[repr(C)]
pub struct ChainMempool {
    pub latest_block: Option<NicheU32Eq2>,
    pub pad_to_378: [u8; 0x378 - std::mem::size_of::<Option<NicheU32Eq2>>()],
    pub mempool: OutMempool,
    pub bucket_guard: OutBucket,
}
impl Serialize for ChainMempool {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("ChainMempool", 3)?;
        st.serialize_field("mempool", &self.mempool)?;
        st.serialize_field("bucket_guard", &self.bucket_guard)?;
        st.serialize_field("latest_block", &self.latest_block)?;
        st.end()
    }
}

// 212 B x 1: 3-variant unit enum { Disabled, ReduceOnly, Enabled }, key "hcm"
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Mode3 {
    Disabled,
    ReduceOnly,
    Enabled,
}

// 714 B x 2: 4-field HilConfig struct, key "hil"
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum HilMode {
    E,
    X,
    D,
}
#[derive(Serialize)]
pub struct HilConfig {
    pub m: HilMode,
    pub half_life: Option<f64>,
    pub max_slippage: f64,
    pub max_n_depositors: u64,
}

macro_rules! mk_multi_const {
    ($S:ident, $T:ty, $key:literal) => {
        pub struct $S {
            pub v0: $T,
            pub v1: $T,
            pub v2: $T,
            pub v3: $T,
            pub v4: $T,
            pub v5: $T,
            pub v6: $T,
            pub v7: $T,
        }
        impl Serialize for $S {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let mut st = s.serialize_struct(stringify!($S), 8)?;
                st.serialize_field($key, &self.v0)?;
                st.serialize_field($key, &self.v1)?;
                st.serialize_field($key, &self.v2)?;
                st.serialize_field($key, &self.v3)?;
                st.serialize_field($key, &self.v4)?;
                st.serialize_field($key, &self.v5)?;
                st.serialize_field($key, &self.v6)?;
                st.serialize_field($key, &self.v7)?;
                st.end()
            }
        }
    };
}

macro_rules! mk_multi_dyn {
    ($S:ident, $T:ty) => {
        pub struct $S {
            pub v0: $T,
            pub v1: $T,
            pub v2: $T,
            pub v3: $T,
            pub v4: $T,
            pub v5: $T,
            pub v6: $T,
            pub v7: $T,
        }
        impl Serialize for $S {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let mut st = s.serialize_struct(stringify!($S), 8)?;
                st.serialize_field("k0", &self.v0)?;
                st.serialize_field("k1a", &self.v1)?;
                st.serialize_field("k2ab", &self.v2)?;
                st.serialize_field("k3abc", &self.v3)?;
                st.serialize_field("k4abcd", &self.v4)?;
                st.serialize_field("k5abcde", &self.v5)?;
                st.serialize_field("k6abcdef", &self.v6)?;
                st.serialize_field("k7abcdefg", &self.v7)?;
                st.end()
            }
        }
    };
}

mk_multi_const!(HostMrb, Option<NMrb>, "mrb");
mk_multi_const!(HostRes, Option<NRes>, "native_token_reserve");
mk_multi_const!(HostHlp, Option<NHlp>, "hlp_start_of_day_account_value");
mk_multi_const!(HostFrz, Option<NFrz>, "scheduled_freeze_height");
mk_multi_const!(HostTok, Option<NTok>, "native_token");
mk_multi_dyn!(HostOptU64Dyn, Option<u64>);
mk_multi_const!(HostOptAddr, Option<Address>, "pmi");
mk_multi_dyn!(HostTimeDyn, Time);
mk_multi_const!(HostOptTime, Option<Time>, "lfd");
mk_multi_dyn!(HostNicheU32, Option<NicheU32Eq2>);
mk_multi_dyn!(HostOptF64, Option<f64>);
mk_multi_const!(HostNicheBool8Col, Option<NicheBoolAt8Col>, "i");
mk_multi_const!(HostNicheU640, Option<NicheU64At0>, "eebl");
mk_multi_const!(HostTiers, StakeDiscountTiers, "stake_discount_tiers");
mk_multi_const!(HostRField, RField, "r");
mk_multi_dyn!(HostChainMempool, ChainMempool);
mk_multi_const!(HostMode3, Mode3, "hcm");
mk_multi_const!(HostBoolPdl, bool, "pdl");
mk_multi_const!(HostHil, HilConfig, "hil");

pub struct HostF64Len3 {
    pub v0: NF64,
    pub v1: NF64,
    pub v2: NF64,
    pub v3: NF64,
    pub v4: NF64,
    pub v5: NF64,
    pub v6: NF64,
    pub v7: NF64,
}
impl Serialize for HostF64Len3 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("HostF64Len3", 8)?;
        st.serialize_field("aaa", &self.v0)?;
        st.serialize_field("bbb", &self.v1)?;
        st.serialize_field("ccc", &self.v2)?;
        st.serialize_field("ddd", &self.v3)?;
        st.serialize_field("eee", &self.v4)?;
        st.serialize_field("fff", &self.v5)?;
        st.serialize_field("ggg", &self.v6)?;
        st.serialize_field("hhh", &self.v7)?;
        st.end()
    }
}

pub struct HostU64Len22 {
    pub v0: NU64L22,
    pub v1: NU64L22,
    pub v2: NU64L22,
    pub v3: NU64L22,
    pub v4: NU64L22,
    pub v5: NU64L22,
    pub v6: NU64L22,
    pub v7: NU64L22,
}
impl Serialize for HostU64Len22 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("HostU64Len22", 8)?;
        st.serialize_field("aaaaaaaaaaaaaaaaaaaaaa", &self.v0)?;
        st.serialize_field("bbbbbbbbbbbbbbbbbbbbbb", &self.v1)?;
        st.serialize_field("cccccccccccccccccccccc", &self.v2)?;
        st.serialize_field("dddddddddddddddddddddd", &self.v3)?;
        st.serialize_field("eeeeeeeeeeeeeeeeeeeeee", &self.v4)?;
        st.serialize_field("ffffffffffffffffffffff", &self.v5)?;
        st.serialize_field("gggggggggggggggggggggg", &self.v6)?;
        st.serialize_field("hhhhhhhhhhhhhhhhhhhhhh", &self.v7)?;
        st.end()
    }
}

pub mod m1 {
    use super::*;
    #[inline(never)]
    pub fn w<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec_named(v)
    }
}

pub mod m2 {
    use super::*;
    #[inline(never)]
    pub fn w<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialize_named_and_compact_roundtrip_smoke() {
        let cfg = HilConfig {
            m: HilMode::X,
            half_life: Some(12.5),
            max_slippage: 0.05,
            max_n_depositors: 1000,
        };
        let named = m1::w(&cfg).expect("to_vec_named HilConfig");
        let compact = m2::w(&cfg).expect("to_vec HilConfig");
        assert!(named.len() > compact.len());
        assert!(named.windows(9).any(|w| w == b"half_life"));
        assert!(named.windows(16).any(|w| w == b"max_n_depositors"));
    }

    #[test]
    fn serialize_rfield_and_mode3_variants() {
        let b_bytes = m1::w(&RField::B).expect("RField::B");
        let c_bytes = m1::w(&RField::C { i: 7, a: 99 }).expect("RField::C");
        assert_eq!(b_bytes, vec![0xa1, b'b']);
        assert!(c_bytes.windows(1).any(|w| w == b"c"));

        let d = m1::w(&Mode3::Disabled).expect("Disabled");
        let r = m1::w(&Mode3::ReduceOnly).expect("ReduceOnly");
        let e = m1::w(&Mode3::Enabled).expect("Enabled");
        assert_eq!(&d[1..], b"disabled");
        assert_eq!(&r[1..], b"reduceOnly");
        assert_eq!(&e[1..], b"enabled");
    }

    #[test]
    fn serialize_option_niche_and_chain_mempool() {
        let cm = ChainMempool {
            latest_block: None,
            pad_to_378: [0; 0x378 - std::mem::size_of::<Option<NicheU32Eq2>>()],
            mempool: OutMempool { p: [1, 2, 3, 4, 5] },
            bucket_guard: OutBucket { p: [6, 7, 8, 9, 10] },
        };
        let bytes = m1::w(&cm).expect("ChainMempool");
        assert!(bytes.windows(7).any(|w| w == b"mempool"));
        assert!(bytes.windows(12).any(|w| w == b"bucket_guard"));
        assert!(bytes.windows(12).any(|w| w == b"latest_block"));
        assert_eq!(*bytes.last().unwrap(), 0xc0);
    }
}

pub mod m3 {
    use super::*;
    #[inline(never)]
    pub fn w<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        let mut se = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
        v.serialize(&mut se)?;
        Ok(se.into_inner())
    }
}

pub mod m4 {
    use super::*;
    #[inline(never)]
    pub fn w<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        let mut se = rmp_serde::Serializer::new(Vec::new());
        v.serialize(&mut se)?;
        Ok(se.into_inner())
    }
}

/// Stand-in for a struct whose serializer stays out of line (only its call is compared).
pub struct OutOfLine(pub [u64; 4]);
impl Serialize for OutOfLine {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("OutOfLine", 2)?;
        st.serialize_field("a", &self.0[0])?;
        st.serialize_field("b", &self.0[3])?;
        st.end()
    }
}

mk_multi_dyn!(HostNdtDyn, chrono::NaiveDateTime);
mk_multi_const!(HostBwf, u64, "bridge2_withdraw_fee");
mk_multi_const!(HostHalted, std::collections::BTreeSet<u32>, "halted_assets");
mk_multi_const!(HostMoh, OutOfLine, "moh");
