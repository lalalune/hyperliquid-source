#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]

pub use base_l1map::{L1Map, L1MapInline, L1MapIter};
use serde::ser::SerializeStruct;
use serde::Serialize;

pub struct BigVal<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for BigVal<N> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("BV", 5)?;
        st.serialize_field("a", &self.0[0])?;
        st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[2])?;
        st.serialize_field("d", &self.0[3])?;
        st.serialize_field("e", &self.0[4])?;
        st.end()
    }
}

#[repr(C)]
pub struct OutPad<const N: usize> {
    pub x: [u64; N],
}
impl<const N: usize> Serialize for OutPad<N> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("OP", 4)?;
        st.serialize_field("a", &self.x[0])?;
        st.serialize_field("b", &self.x[1])?;
        st.serialize_field("c", &self.x[0])?;
        st.serialize_field("d", &self.x[1])?;
        st.end()
    }
}

#[repr(C)]
pub struct TagField<const TAG: usize, const N: usize> {
    pub x: [u64; N],
}
impl<const TAG: usize, const N: usize> Serialize for TagField<TAG, N> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("TF", 4)?;
        st.serialize_field("a", &self.x[0])?;
        st.serialize_field("b", &self.x[1])?;
        st.serialize_field("c", &self.x[0])?;
        st.serialize_field("d", &self.x[1])?;
        st.end()
    }
}

macro_rules! mk_multi_const {
    ($S:ident, $T:ty, $key:literal) => {
        pub struct $S {
            pub v0: $T, pub v1: $T, pub v2: $T, pub v3: $T,
            pub v4: $T, pub v5: $T, pub v6: $T, pub v7: $T,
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
            pub v0: $T, pub v1: $T, pub v2: $T, pub v3: $T,
            pub v4: $T, pub v5: $T, pub v6: $T, pub v7: $T,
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

// --- A. 11 L1Map const-key helpers (298x6, 295x2, 286x2, 280x1) ---
#[derive(Serialize)] pub struct M48K3(pub L1Map<u64, BigVal<5>>);
#[derive(Serialize)] pub struct M48K20(pub L1Map<u64, BigVal<5>>);
#[derive(Serialize)] pub struct M48K24(pub L1Map<u64, BigVal<5>>);
#[derive(Serialize)] pub struct M48K32(pub L1Map<u64, BigVal<5>>);
#[derive(Serialize)] pub struct M80K20(pub L1Map<u64, BigVal<9>>);
#[derive(Serialize)] pub struct M168K3(pub L1Map<u64, BigVal<20>>);
#[derive(Serialize)] pub struct M208K3(pub L1Map<u64, BigVal<25>>);
#[derive(Serialize)] pub struct M56K17(pub L1Map<u64, BigVal<6>>);
#[derive(Serialize)] pub struct M56K3(pub L1Map<u64, BigVal<6>>);
#[derive(Serialize)] pub struct M32K3(pub L1Map<u64, BigVal<3>>);

mk_multi_const!(HM48K3, M48K3, "k03");
mk_multi_const!(HM48K20, M48K20, "key_len_20_aaaaaaaaa");
mk_multi_const!(HM48K24, M48K24, "key_len_24_aaaaaaaaaaaaa");
mk_multi_const!(HM48K32, M48K32, "key_len_32_aaaaaaaaaaaaaaaaaaaaa");
mk_multi_const!(HM80K20, M80K20, "key_len_20_bbbbbbbbb");
mk_multi_const!(HM168K3, M168K3, "a03");
mk_multi_const!(HM208K3, M208K3, "b03");
mk_multi_const!(HM56K17, M56K17, "key_len_17_aaaaaa");
mk_multi_const!(HM56K3, M56K3, "c03");
mk_multi_const!(HM32K3, M32K3, "uts");

// --- B. Option helpers (333x3, 316x1, 304x1) ---
#[derive(Serialize, Clone, Copy)] pub struct OptU64A(pub u64);
#[derive(Serialize, Clone, Copy)] pub struct OptU64B(pub u64);
#[derive(Serialize, Clone, Copy)] pub struct OptU64C(pub u64);
mk_multi_const!(HOptU64A, Option<OptU64A>, "opt_len_12_a");
mk_multi_const!(HOptU64B, Option<OptU64B>, "opt_len_20_aaaaaaaaa");
mk_multi_const!(HOptU64C, Option<OptU64C>, "opt_len_23_aaaaaaaaaaaa");

#[derive(Serialize, Clone, Copy)] pub struct OptF64(pub f64);
mk_multi_dyn!(HOptF64, Option<OptF64>);

#[derive(Serialize, Clone)]
#[repr(u32)]
pub enum NicheU32Eq2 {
    A { a: u64, b: u64, c: String },
    B { a: u64, b: u64, c: String },
}
mk_multi_dyn!(HOptNiche2, Option<NicheU32Eq2>);

// --- C. u64 helpers (145x3, 138x1) ---
#[derive(Serialize, Clone, Copy)] pub struct U64K3(pub u64);
#[derive(Serialize, Clone, Copy)] pub struct U64K20(pub u64);
#[derive(Serialize, Clone, Copy)] pub struct U64K25(pub u64);
#[derive(Serialize, Clone, Copy)] pub struct U64K22(pub u64);
mk_multi_const!(HU64K3, U64K3, "u03");
mk_multi_const!(HU64K20, U64K20, "u64_key_len_20_aaaaa");
mk_multi_const!(HU64K25, U64K25, "u64_key_len_25_aaaaaaaaaa");

pub struct HU64K22 {
    pub v0: U64K22, pub v1: U64K22, pub v2: U64K22, pub v3: U64K22,
    pub v4: U64K22, pub v5: U64K22, pub v6: U64K22, pub v7: U64K22,
}
impl Serialize for HU64K22 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("HU64K22", 8)?;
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

// --- D. f64 helpers (95x1, 90x1) & ref helpers (92x6, 86x4) ---
#[derive(Serialize, Clone, Copy)] pub struct NF64L3(pub f64);
#[derive(Serialize, Clone, Copy)] pub struct NF64Dyn(pub f64);
pub struct HF64L3 {
    pub v0: NF64L3, pub v1: NF64L3, pub v2: NF64L3, pub v3: NF64L3,
    pub v4: NF64L3, pub v5: NF64L3, pub v6: NF64L3, pub v7: NF64L3,
}
impl Serialize for HF64L3 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("HF64L3", 8)?;
        st.serialize_field("k0a", &self.v0)?;
        st.serialize_field("k1b", &self.v1)?;
        st.serialize_field("k2c", &self.v2)?;
        st.serialize_field("k3d", &self.v3)?;
        st.serialize_field("k4e", &self.v4)?;
        st.serialize_field("k5f", &self.v5)?;
        st.serialize_field("k6g", &self.v6)?;
        st.serialize_field("k7h", &self.v7)?;
        st.end()
    }
}
mk_multi_dyn!(HF64Dyn, NF64Dyn);

mk_multi_const!(HRefK3, TagField<1, 4>, "r03");
mk_multi_const!(HRefK7, TagField<2, 4>, "r07_aaa");
mk_multi_const!(HRefK9, TagField<3, 4>, "r09_aaaaa");
mk_multi_const!(HRefK19, TagField<4, 4>, "r19_aaaaaaaaaaaaaaa");
mk_multi_const!(HRefK21, TagField<5, 4>, "r21_aaaaaaaaaaaaaaaaa");
mk_multi_dyn!(HRefDyn, TagField<6, 4>);
mk_multi_dyn!(HVecDyn, Vec<BigVal<5>>);

#[derive(Clone, Copy)] pub struct DynU64(pub u64);
impl Serialize for DynU64 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("DU", 4)?;
        st.serialize_field("a", &self.0)?; st.serialize_field("b", &self.0)?;
        st.serialize_field("c", &self.0)?; st.serialize_field("d", &self.0)?;
        st.end()
    }
}
#[derive(Clone, Copy)] pub struct DynBG(pub [u64; 2]);
impl Serialize for DynBG {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("BG", 4)?;
        st.serialize_field("a", &self.0[0])?; st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[0])?; st.serialize_field("d", &self.0[1])?;
        st.end()
    }
}
#[derive(Clone, Copy)] pub struct DynMap(pub [u64; 4]);
impl Serialize for DynMap {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("DM", 4)?;
        st.serialize_field("a", &self.0[0])?; st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[2])?; st.serialize_field("d", &self.0[3])?;
        st.end()
    }
}
#[derive(Clone, Copy)] pub struct DynTime(pub [u32; 3]);
impl Serialize for DynTime {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("DT", 4)?;
        st.serialize_field("a", &self.0[0])?; st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[2])?; st.serialize_field("d", &self.0[0])?;
        st.end()
    }
}
mk_multi_dyn!(HDynU64, DynU64);
mk_multi_dyn!(HDynBG, DynBG);
mk_multi_dyn!(HDynMap, DynMap);
mk_multi_dyn!(HDynTime, DynTime);
mk_multi_const!(HC6, TagField<106, 8>, "c06");
mk_multi_const!(HC7, TagField<107, 4>, "c07");
mk_multi_const!(HC9, TagField<109, 11>, "c09");
mk_multi_const!(HC10, TagField<110, 7>, "c10");
mk_multi_const!(HC13, TagField<113, 4>, "c13");
mk_multi_const!(HC16, TagField<116, 4>, "c16");
mk_multi_const!(HC18, TagField<118, 4>, "c18");
mk_multi_const!(HC19, TagField<119, 8>, "c19");
mk_multi_const!(HC21, TagField<121, 3>, "c21");
mk_multi_const!(HC22, TagField<122, 3>, "c22");
mk_multi_const!(HC23, TagField<123, 4>, "c23");

#[repr(C)]
pub struct CStaking {
    pub stakes: OutPad<17>,
    pub opt_nt: Option<OptU64B>,
    pub c10: TagField<110, 7>,
    pub validator_to_profile: L1MapInline<u64, BigVal<13>>, // stride 0x70 = 112 B!
    pub c6: TagField<106, 8>,
    pub c7: TagField<107, 4>,
    pub c9: TagField<109, 11>,
    pub jail_until: DynMap,
    pub signer_unjail: DynMap,
    pub c13: TagField<113, 4>,
    pub c16: TagField<116, 4>,
    pub c18: TagField<118, 4>,
    pub c19: TagField<119, 8>,
    pub c23: TagField<123, 4>,
    pub stakes_decay_bg: DynBG,
    pub stage_reward_bg: DynBG,
    pub dist_reward_bg: DynBG,
    pub allowed_validators: Vec<BigVal<6>>,
    pub broadcasters: Vec<BigVal<7>>,
    pub self_delegation_req: DynU64,
    pub c21: TagField<121, 3>,
    pub c22: TagField<122, 3>,
    pub gms: NF64L3,
    pub vms: NF64L3,
    pub lsc: DynTime,
    pub allow_all_validators: bool,
}
impl Serialize for CStaking {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("CStaking", 26)?;
        st.serialize_field("stakes", &self.stakes)?;
        st.serialize_field("allowed_validators", &self.allowed_validators)?;
        st.serialize_field("allow_all_validators", &self.allow_all_validators)?;
        st.serialize_field("broadcasters", &self.broadcasters)?;
        st.serialize_field("validator_to_profile", &self.validator_to_profile)?;
        st.serialize_field("c06", &self.c6)?;
        st.serialize_field("c07", &self.c7)?;
        st.serialize_field("stakes_decay_bucket_guard", &self.stakes_decay_bg)?;
        st.serialize_field("c09", &self.c9)?;
        st.serialize_field("c10", &self.c10)?;
        st.serialize_field("jail_until", &self.jail_until)?;
        st.serialize_field("signer_to_last_manual_unjail_time", &self.signer_unjail)?;
        st.serialize_field("c13", &self.c13)?;
        st.serialize_field("opt_len_20_aaaaaaaaa", &self.opt_nt)?;
        st.serialize_field("stage_reward_bucket_guard", &self.stage_reward_bg)?;
        st.serialize_field("c16", &self.c16)?;
        st.serialize_field("distribute_reward_bucket_guard", &self.dist_reward_bg)?;
        st.serialize_field("c18", &self.c18)?;
        st.serialize_field("c19", &self.c19)?;
        st.serialize_field("self_delegation_requirement", &self.self_delegation_req)?;
        st.serialize_field("c21", &self.c21)?;
        st.serialize_field("c22", &self.c22)?;
        st.serialize_field("c23", &self.c23)?;
        st.serialize_field("lsc", &self.lsc)?;
        st.serialize_field("gms", &self.gms)?;
        st.serialize_field("vms", &self.vms)?;
        st.end()
    }
}
mk_multi_const!(HCStaking, CStaking, "c_staking");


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
    use std::collections::VecDeque;

    #[test]
    fn cstaking_and_l1map_encode_named_and_tuple() {
        let mut q = VecDeque::new();
        q.push_back((1u64, BigVal([10; 13])));
        let cs = CStaking {
            stakes: OutPad { x: [1; 17] },
            opt_nt: Some(OptU64B(42)),
            c10: TagField { x: [2; 7] },
            validator_to_profile: L1MapInline(L1Map::Small(q)),
            c6: TagField { x: [3; 8] }, c7: TagField { x: [4; 4] }, c9: TagField { x: [5; 11] },
            jail_until: DynMap([6; 4]), signer_unjail: DynMap([7; 4]),
            c13: TagField { x: [8; 4] }, c16: TagField { x: [9; 4] },
            c18: TagField { x: [10; 4] }, c19: TagField { x: [11; 8] }, c23: TagField { x: [12; 4] },
            stakes_decay_bg: DynBG([13; 2]), stage_reward_bg: DynBG([14; 2]), dist_reward_bg: DynBG([15; 2]),
            allowed_validators: vec![BigVal([16; 6])], broadcasters: vec![BigVal([17; 7])],
            self_delegation_req: DynU64(18),
            c21: TagField { x: [19; 3] }, c22: TagField { x: [20; 3] },
            gms: NF64L3(1.5), vms: NF64L3(2.5), lsc: DynTime([21, 22, 23]),
            allow_all_validators: true,
        };
        let named = m1::w(&cs).expect("to_vec_named");
        let tuple = m2::w(&cs).expect("to_vec");
        assert!(named.len() > tuple.len());
        assert!(named.windows(20).any(|w| w == b"validator_to_profile"));
        assert!(named.windows(20).any(|w| w == b"allow_all_validators"));
    }

    #[test]
    fn option_niche_and_u64_helpers_encode() {
        let none_v: Option<NicheU32Eq2> = None;
        let some_v: Option<NicheU32Eq2> = Some(NicheU32Eq2::A { a: 7, b: 8, c: "ok".into() });
        assert_eq!(m1::w(&none_v).unwrap(), vec![0xc0]);
        assert!(m1::w(&some_v).unwrap().len() > 4);
        assert_eq!(m1::w(&U64K22(9)).unwrap(), vec![0x09]);
    }
}

#[derive(Serialize)] pub struct M40H(pub L1Map<u64, BigVal<4>>);
mk_multi_const!(HM40H, M40H, "h");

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

#[derive(Serialize)] pub struct M32T(pub L1Map<u64, BigVal<3>>);
mk_multi_const!(HTokState, M32T, "tokenToState");
#[derive(Serialize)] pub struct M16C(pub L1Map<u64, BigVal<1>>);
mk_multi_const!(HWo, M16C, "wo");

pub struct ScaleT(pub f64);
impl Serialize for ScaleT {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTupleStruct;
        let mut t = s.serialize_tuple_struct("ScaleT", 2)?;
        t.serialize_field(&self.0)?;
        t.serialize_field(&0u64)?;
        t.end()
    }
}
mk_multi_const!(HUsdcScale, ScaleT, "usdc_ntl_scale");

#[derive(Clone, Copy)] pub struct DexMeta(pub [u64; 6]);
impl Serialize for DexMeta {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("DexMeta", 6)?;
        st.serialize_field("a", &self.0[0])?; st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[2])?; st.serialize_field("d", &self.0[3])?;
        st.serialize_field("e", &self.0[4])?; st.serialize_field("f", &self.0[5])?;
        st.end()
    }
}
mk_multi_const!(HMoh, DexMeta, "moh");
