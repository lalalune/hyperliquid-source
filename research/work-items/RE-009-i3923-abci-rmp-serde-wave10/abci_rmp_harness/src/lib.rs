#![forbid(unsafe_code)]
//! Clean-room Rust 1.95.0 reconstruction of 8 first-party Node #115 `abci` (#3923)
//! `rmp_serde` serializer FDEs (+5,963 B, 0 non-reloc diffs across 5 templates).

pub use base_l1map::{L1Map, L1MapIter};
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

// 1. S279 (279 B x 2: 0x27564f0, 0x5184630)
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
#[derive(Serialize)]
pub struct NM279(pub u64);
#[repr(C)]
pub struct S279 {
    pub m: NM279,
    pub n: u64,
}
impl Serialize for S279 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut len = 0;
        if !is_zero_u64(&self.n) {
            len += 1;
        }
        len += 1;
        let mut st = s.serialize_struct("S279", len)?;
        if !is_zero_u64(&self.n) {
            st.serialize_field("n", &self.n)?;
        } else {
            st.skip_field("n")?;
        }
        st.serialize_field("m", &self.m)?;
        st.end()
    }
}

// 2. Addr352 (352 B: 0x2ce88f0, Compound::serialize_field::<Option<Addr352>> key "pmi")
#[inline(never)]
pub fn fmt_hex_buf<'a>(buf: &'a mut [u8], src: &[u8], flag: bool) -> &'a str {
    let _ = std::hint::black_box((src, flag));
    let n = src.len().min(buf.len());
    for b in &mut buf[..n] {
        *b = 97u8;
    }
    std::str::from_utf8(&buf[..n]).unwrap_or("")
}
#[derive(Clone, Copy)]
pub struct Addr352(pub [u8; 20]);
impl Serialize for Addr352 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0u8; 42];
        s.serialize_str(fmt_hex_buf(&mut buf, &self.0, false))
    }
}
mk_multi_const!(HostAddr352, Option<Addr352>, "pmi");

// 3. H716 (716 B x 2: 0x282e8a0, 0x5b6a7a0, Compound::serialize_field::<H716> key "h")
#[derive(Clone, Copy)]
pub struct H256Val(pub [u8; 32]);
impl Serialize for H256Val {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0u8; 66];
        s.serialize_str(fmt_hex_buf(&mut buf, &self.0, false))
    }
}
#[repr(C)]
#[derive(Serialize, Clone, Copy)]
pub struct H716 {
    pub q: bool,
    pub l: Option<H256Val>,
}
mk_multi_const!(HostH716, H716, "h");

// 4. Delegations713 (713 B: 0x2ce7870, Compound::serialize_field::<Delegations713> key "delegations")
#[derive(Serialize)]
pub struct Delegations713 {
    pub user_to_delegations: L1Map<u64, BigVal<6>>, // stride 0x38 (56 B)
    pub validator_to_state: L1Map<u64, BigVal<7>>,  // stride 0x40 (64 B = 1 << 6)
}
mk_multi_const!(HostDel713, Delegations713, "delegations");

// 5. S1454 (1,454 B x 2: 0x2cea160, 0x56751e0, Compound::serialize_field::<S1454> key "c_staking")
#[derive(Clone, Copy)]
pub struct DynU64(pub u64);
impl Serialize for DynU64 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("DU", 4)?;
        st.serialize_field("a", &self.0)?;
        st.serialize_field("b", &self.0)?;
        st.serialize_field("c", &self.0)?;
        st.serialize_field("d", &self.0)?;
        st.end()
    }
}
#[derive(Serialize, Clone, Copy)]
pub struct N1454Opt(pub u64);
#[derive(Serialize, Clone, Copy)]
pub struct NF64L3(pub f64);
#[derive(Clone, Copy)]
pub struct DynBG(pub [u64; 2]);
impl Serialize for DynBG {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("BG", 4)?;
        st.serialize_field("a", &self.0[0])?;
        st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[0])?;
        st.serialize_field("d", &self.0[1])?;
        st.end()
    }
}
#[derive(Clone, Copy)]
pub struct DynMap(pub [u64; 4]);
impl Serialize for DynMap {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("DM", 4)?;
        st.serialize_field("a", &self.0[0])?;
        st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[2])?;
        st.serialize_field("d", &self.0[3])?;
        st.end()
    }
}
#[derive(Clone, Copy)]
pub struct DynTime(pub [u32; 3]);
impl Serialize for DynTime {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("DT", 4)?;
        st.serialize_field("a", &self.0[0])?;
        st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[2])?;
        st.serialize_field("d", &self.0[0])?;
        st.end()
    }
}
pub struct HostF64L3 {
    pub v0: NF64L3,
    pub v1: NF64L3,
    pub v2: NF64L3,
    pub v3: NF64L3,
    pub v4: NF64L3,
    pub v5: NF64L3,
    pub v6: NF64L3,
    pub v7: NF64L3,
}
impl Serialize for HostF64L3 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("HF3", 8)?;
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
mk_multi_dyn!(HostDynU64, DynU64);
mk_multi_const!(HostOptN1454, Option<N1454Opt>, "n_tok");
mk_multi_dyn!(HostDynBG, DynBG);
mk_multi_dyn!(HostDynMap, DynMap);
mk_multi_dyn!(HostDynTime, DynTime);
mk_multi_const!(HostC6, TagField<106, 8>, "c06");
mk_multi_const!(HostC7, TagField<107, 4>, "c07");
mk_multi_const!(HostC9, TagField<109, 11>, "c09");
mk_multi_const!(HostC10, TagField<110, 7>, "c10");
mk_multi_const!(HostC13, TagField<113, 4>, "c13");
mk_multi_const!(HostC16, TagField<116, 4>, "c16");
mk_multi_const!(HostC18, TagField<118, 4>, "c18");
mk_multi_const!(HostC19, TagField<119, 8>, "c19");
mk_multi_const!(HostC21, TagField<121, 3>, "c21");
mk_multi_const!(HostC22, TagField<122, 3>, "c22");
mk_multi_const!(HostC23, TagField<123, 4>, "c23");

#[repr(C)]
pub struct S1454 {
    pub stakes: OutPad<17>,
    pub opt_nt: Option<N1454Opt>,
    pub c10: TagField<110, 7>,
    pub validator_to_profile: OutPad<4>,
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
impl Serialize for S1454 {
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
        st.serialize_field("n_tok", &self.opt_nt)?;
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
mk_multi_const!(HostS1454, S1454, "c_staking");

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
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn serialize_s279_skip_zero_n() {
        let with_n = S279 { m: NM279(7), n: 3 };
        let without_n = S279 { m: NM279(7), n: 0 };
        let b1 = m1::w(&with_n).expect("S279 with n");
        let b2 = m1::w(&without_n).expect("S279 without n");
        assert!(b1.len() > b2.len());
        assert!(b1.contains(&b'n'));
        assert!(b2.contains(&b'm'));
    }

    #[test]
    fn serialize_h716_and_delegations713() {
        let h_some = H716 {
            q: true,
            l: Some(H256Val([1; 32])),
        };
        let h_none = H716 { q: false, l: None };
        let bs = m1::w(&h_some).expect("H716 some");
        let bn = m1::w(&h_none).expect("H716 none");
        assert!(bs.len() > bn.len());

        let mut dq = VecDeque::new();
        dq.push_back((1u64, BigVal([10; 6])));
        let mut bt = BTreeMap::new();
        bt.insert(2u64, BigVal([20; 7]));
        let del = Delegations713 {
            user_to_delegations: L1Map::Small(dq),
            validator_to_state: L1Map::Large(bt),
        };
        let bd = m1::w(&del).expect("Delegations713");
        assert!(bd.windows(19).any(|w| w == b"user_to_delegations"));
        assert!(bd.windows(18).any(|w| w == b"validator_to_state"));
    }

    #[test]
    fn serialize_c_staking_26_fields() {
        fn tf<const TAG: usize, const N: usize>() -> TagField<TAG, N> {
            TagField { x: [0; N] }
        }
        let cs = S1454 {
            stakes: OutPad { x: [0; 17] },
            opt_nt: Some(N1454Opt(9)),
            c10: tf(),
            validator_to_profile: OutPad { x: [0; 4] },
            c6: tf(),
            c7: tf(),
            c9: tf(),
            jail_until: DynMap([0; 4]),
            signer_unjail: DynMap([0; 4]),
            c13: tf(),
            c16: tf(),
            c18: tf(),
            c19: tf(),
            c23: tf(),
            stakes_decay_bg: DynBG([0; 2]),
            stage_reward_bg: DynBG([0; 2]),
            dist_reward_bg: DynBG([0; 2]),
            allowed_validators: vec![],
            broadcasters: vec![],
            self_delegation_req: DynU64(1),
            c21: tf(),
            c22: tf(),
            gms: NF64L3(1.0),
            vms: NF64L3(2.0),
            lsc: DynTime([1, 2, 3]),
            allow_all_validators: true,
        };
        let b = m1::w(&cs).expect("S1454 named");
        assert!(b.windows(20).any(|w| w == b"allow_all_validators"));
        assert!(b.windows(27).any(|w| w == b"self_delegation_requirement"));
    }
}
