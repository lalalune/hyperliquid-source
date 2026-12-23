#![forbid(unsafe_code)]
//! Copy of the RE-009 wave-9 abci rmp harness (#3923), used by RE-002-i11389-p18-staking-link to rebuild the derived
//! `<StakingLink as Serialize>::serialize` of node #115. Changes: `StakingLink` (user = alloy `Address`) replaces the
//! `Bytes21` stand-in as the `user_to_staking_link2` value, plus the `LinkCompany` build device.

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

pub use base_l1map::{L1Map, L1MapIter};
use serde::ser::SerializeStruct;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

/// Same-crate `L1Map` variant (emits `cmp [r14+0xb], 0; je` for intra-crate abci copies).
pub enum LocalL1Map<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}

enum LocalL1MapIterInner<'a, K, V> {
    Large(std::collections::btree_map::Iter<'a, K, V>),
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
}

pub struct LocalL1MapIter<'a, K, V>(LocalL1MapIterInner<'a, K, V>);

impl<'a, K, V> Iterator for LocalL1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            LocalL1MapIterInner::Large(it) => it.next(),
            LocalL1MapIterInner::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            LocalL1MapIterInner::Large(it) => it.size_hint(),
            LocalL1MapIterInner::Small(it) => it.size_hint(),
        }
    }
}

impl<'a, K, V> ExactSizeIterator for LocalL1MapIter<'a, K, V> {
    fn len(&self) -> usize {
        match &self.0 {
            LocalL1MapIterInner::Large(it) => it.len(),
            LocalL1MapIterInner::Small(it) => it.len(),
        }
    }
}

impl<K, V> LocalL1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> LocalL1MapIter<'_, K, V> {
        let inner = match self {
            LocalL1Map::Large(m) => LocalL1MapIterInner::Large(m.iter()),
            LocalL1Map::Small(d) => LocalL1MapIterInner::Small(d.iter()),
        };
        LocalL1MapIter(inner)
    }
}

impl<K: Serialize, V: Serialize> Serialize for LocalL1Map<K, V> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.iter())
    }
}

pub struct BigVal<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for BigVal<N> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("BigVal", 5)?;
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
        let mut st = s.serialize_struct("OutPad", 4)?;
        st.serialize_field("a", &self.x[0])?;
        st.serialize_field("b", &self.x[1])?;
        st.serialize_field("c", &self.x[0])?;
        st.serialize_field("d", &self.x[1])?;
        st.end()
    }
}

// 1. S276 (276 B x 2): 0x276ee60, 0x5b065e0
#[derive(Serialize)]
pub struct NMptc(pub u64);
#[derive(Serialize)]
pub struct NPtc(pub u64);
#[derive(Serialize)]
pub struct S276 {
    pub mptc: NMptc,
    pub ptc: NPtc,
}

// 2. S323 (323 B x 2): 0x2bbb8d0, 0x537f140
#[repr(C)]
pub struct OutEr {
    pub pad: [u64; 6],
    pub len: usize,
}
impl OutEr {
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}
pub struct OutErIter<'a>(&'a OutEr);
impl<'a> Iterator for OutErIter<'a> {
    type Item = u64;
    #[inline(never)]
    fn next(&mut self) -> Option<u64> {
        let _ = std::hint::black_box(self.0);
        if self.0.len == 0 {
            None
        } else {
            Some(self.0.pad[0])
        }
    }
}
impl Serialize for OutEr {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(OutErIter(self))
    }
}
#[repr(C)]
#[derive(Serialize)]
pub struct S323 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e: Option<f64>,
    #[serde(skip_serializing_if = "OutEr::is_empty")]
    pub er: OutEr,
}

// 3. S353 (353 B x 2): 0x29a08e0, 0x517ec20
pub struct OkmInner {
    pub a: u64,
    pub b: u64,
    pub c: u64,
}
impl Serialize for OkmInner {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("OkmInner", 3)?;
        st.serialize_field("a", &self.a)?;
        st.serialize_field("b", &self.b)?;
        st.serialize_field("c", &self.c)?;
        st.end()
    }
}
#[derive(Serialize)]
pub struct OracleKindMap(pub OkmInner);
#[derive(Serialize, Clone, Copy)]
pub enum OracleKind {
    Oracle,
    ReferenceOracle,
}
#[repr(C)]
#[derive(Serialize)]
pub struct S353 {
    pub u: OracleKindMap,
    #[serde(skip)]
    pub _pad: [u8; 0x30],
    pub l: OracleKind,
}

// 4. S431 (431 B x 1): 0x547d200 (L1Map stride 0x98 = 152 B)
#[derive(Serialize)]
pub struct S431 {
    pub ntt: L1Map<u64, BigVal<18>>,
}

// 5. S434 (434 B x 1): 0x5363e30 (L1Map stride 41 B = 20 + 21)
pub struct Bytes20(pub [u8; 20]);
impl Serialize for Bytes20 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        s.serialize_bytes(&self.0)
    }
}
pub use alloy_primitives::Address as User;
#[derive(Serialize)]
pub enum StakingLink {
    Requested { staking_user: User },
    TradingUser { staking_user: User },
    StakingUser { trading_user: User },
}
pub struct Bytes21(pub [u8; 21]);
#[derive(Serialize)]
pub enum LinkCompany {
    Alpha { first_user: User, second_user: User },
    Beta { owner: User, delegate: User, payer: User },
}
impl Serialize for Bytes21 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        s.serialize_bytes(&self.0)
    }
}
#[derive(Serialize)]
pub struct S434 {
    pub user_to_staking_link2: L1Map<Bytes20, StakingLink>,
}

// 6 & 7. S499 (499 B: 0x5aeade0, stride 32 B) & S519 (519 B: 0x5aeb0f0, stride 80 B)
#[derive(Serialize)]
pub struct NInitR1(pub u64);
#[derive(Serialize)]
pub struct NInitR2(pub u64);
#[derive(Serialize)]
pub struct S499 {
    pub initial_round: NInitR1,
    pub round_to_val: L1Map<u64, BigVal<3>>,
}
#[derive(Serialize)]
pub struct S519 {
    pub initial_round: NInitR2,
    pub round_to_val: L1Map<u64, BigVal<9>>,
}

#[derive(Serialize)]
pub struct HeapElem {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
}

// 8. S508 (508 B: 0x4d748f0)
#[derive(Serialize)]
pub struct NPeriod1(pub u64);
#[derive(Serialize)]
pub struct NCurR1(pub u64);
#[repr(C)]
pub struct S508 {
    pub epoch_values: S499,
    pub period: NPeriod1,
    pub current: Vec<HeapElem>,
    pub n_keep: u64,
    pub current_round: NCurR1,
}
impl Serialize for S508 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("S508", 5)?;
        st.serialize_field("epoch_values", &self.epoch_values)?;
        st.serialize_field("current", &self.current)?;
        st.serialize_field("period", &self.period)?;
        st.serialize_field("n_keep", &self.n_keep)?;
        st.serialize_field("current_round", &self.current_round)?;
        st.end()
    }
}

// 9. S511 (511 B: 0x4d74d40)
#[derive(Serialize)]
pub struct NPeriod2(pub u64);
#[derive(Serialize)]
pub struct NCurR2(pub u64);
#[repr(C)]
pub struct S511 {
    pub current: OutPad<9>,
    pub epoch_values: S519,
    pub period: NPeriod2,
    pub n_keep: u64,
    pub current_round: NCurR2,
}
impl Serialize for S511 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("S511", 5)?;
        st.serialize_field("epoch_values", &self.epoch_values)?;
        st.serialize_field("current", &self.current)?;
        st.serialize_field("period", &self.period)?;
        st.serialize_field("n_keep", &self.n_keep)?;
        st.serialize_field("current_round", &self.current_round)?;
        st.end()
    }
}

// 10. S766 (766 B: 0x5a0cae0)
#[derive(Serialize)]
pub struct S766 {
    pub running_heap: Vec<HeapElem>,
    pub user_to_id_to_state: L1Map<u64, BigVal<6>>,
    pub user_to_id_to_waiting: L1Map<u64, BigVal<6>>,
}

// 11. S767 (767 B x 2: 0x276b8a0, 0x51a77c0)
#[derive(Serialize)]
pub struct S767Field6(pub BigVal<6>);
pub struct S767Field6Host {
    pub v0: S767Field6,
    pub v1: S767Field6,
    pub v2: S767Field6,
    pub v3: S767Field6,
    pub v4: S767Field6,
    pub v5: S767Field6,
    pub v6: S767Field6,
    pub v7: S767Field6,
}
impl Serialize for S767Field6Host {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("H", 8)?;
        st.serialize_field("k", &self.v0)?;
        st.serialize_field("k", &self.v1)?;
        st.serialize_field("k", &self.v2)?;
        st.serialize_field("k", &self.v3)?;
        st.serialize_field("k", &self.v4)?;
        st.serialize_field("k", &self.v5)?;
        st.serialize_field("k", &self.v6)?;
        st.serialize_field("k", &self.v7)?;
        st.end()
    }
}
#[derive(Serialize)]
pub struct NEpochDur(pub u64);
#[derive(Serialize)]
pub struct NActEpoch(pub u64);
#[derive(Serialize)]
pub struct NCurEpoch(pub u64);
#[repr(C)]
pub struct S767 {
    pub epoch_states: L1Map<u64, BigVal<6>>,
    pub cur_epoch_state: OutPad<6>,
    pub epoch_duration_seconds: NEpochDur,
    pub active_epoch: NActEpoch,
    pub cur_epoch: NCurEpoch,
    pub extra: S767Field6,
}
impl Serialize for S767 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("S767", 6)?;
        st.serialize_field("epoch_states", &self.epoch_states)?;
        st.serialize_field("active_epoch", &self.active_epoch)?;
        st.serialize_field("cur_epoch_state", &self.cur_epoch_state)?;
        st.serialize_field("cur_epoch", &self.cur_epoch)?;
        st.serialize_field("epoch_duration_seconds", &self.epoch_duration_seconds)?;
        st.serialize_field("k", &self.extra)?;
        st.end()
    }
}

// 12. S781 (781 B: 0x5a03320)
#[repr(C)]
pub struct S781 {
    pub m: Option<f64>,
    pub v: L1Map<u64, BigVal<5>>,
    pub b: OutPad<4>,
}
impl Serialize for S781 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("S781", 3)?;
        st.serialize_field("v", &self.v)?;
        st.serialize_field("m", &self.m)?;
        st.serialize_field("b", &self.b)?;
        st.end()
    }
}

// 13. S897 (897 B x 2: 0x275ce30, 0x518c8d0)
#[repr(C)]
pub struct S897 {
    pub at2: L1Map<u64, BigVal<37>>,
    pub prune_bucket_guard: OutPad<2>,
    pub hc: OutPad<2>,
    pub active: bool,
}
impl Serialize for S897 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("S897", 4)?;
        st.serialize_field("prune_bucket_guard", &self.prune_bucket_guard)?;
        st.serialize_field("at2", &self.at2)?;
        st.serialize_field("active", &self.active)?;
        st.serialize_field("hc", &self.hc)?;
        st.end()
    }
}

// 14. Local766 (766 B: 0x2d293a0, same-crate L1Map variant of S766)
#[derive(Serialize)]
pub struct Local766 {
    pub running_heap: Vec<HeapElem>,
    pub user_to_id_to_state: LocalL1Map<u64, BigVal<6>>,
    pub user_to_id_to_waiting: LocalL1Map<u64, BigVal<6>>,
}

// 15. Local781 (781 B: 0x2d21860, same-crate L1Map variant of S781)
#[repr(C)]
pub struct Local781 {
    pub m: Option<f64>,
    pub v: LocalL1Map<u64, BigVal<5>>,
    pub b: OutPad<4>,
}
impl Serialize for Local781 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Local781", 3)?;
        st.serialize_field("v", &self.v)?;
        st.serialize_field("m", &self.m)?;
        st.serialize_field("b", &self.b)?;
        st.end()
    }
}

// 16. Local524 (524 B: 0x2d1f980, spot_to_range / ensure_order_bucket_guard)
#[derive(Serialize)]
pub struct Local524 {
    pub spot_to_range: LocalL1Map<u64, BigVal<4>>,
    pub ensure_order_bucket_guard: OutPad<2>,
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
    fn serialize_s276_and_s353_named_vs_compact() {
        let s276 = S276 {
            mptc: NMptc(10),
            ptc: NPtc(20),
        };
        let named = m1::w(&s276).expect("S276 named");
        let compact = m2::w(&s276).expect("S276 compact");
        assert!(named.len() > compact.len());
        assert!(named.windows(4).any(|w| w == b"mptc"));
        assert!(named.windows(3).any(|w| w == b"ptc"));

        let s353 = S353 {
            u: OracleKindMap(OkmInner { a: 1, b: 2, c: 3 }),
            _pad: [0; 0x30],
            l: OracleKind::ReferenceOracle,
        };
        let b = m1::w(&s353).expect("S353 named");
        assert!(b.windows(15).any(|w| w == b"ReferenceOracle"));
    }

    #[test]
    fn serialize_l1map_small_and_large_in_s766_and_s897() {
        let mut dq = VecDeque::new();
        dq.push_back((1u64, BigVal([10; 6])));
        let mut bt = BTreeMap::new();
        bt.insert(2u64, BigVal([20; 6]));
        let s766 = S766 {
            running_heap: vec![HeapElem {
                a: 1,
                b: 2,
                c: 3,
                d: 4,
            }],
            user_to_id_to_state: L1Map::Small(dq),
            user_to_id_to_waiting: L1Map::Large(bt),
        };
        let bytes = m1::w(&s766).expect("S766 named");
        assert!(bytes.windows(12).any(|w| w == b"running_heap"));
        assert!(bytes.windows(19).any(|w| w == b"user_to_id_to_state"));
        assert!(bytes.windows(21).any(|w| w == b"user_to_id_to_waiting"));

        let s897 = S897 {
            at2: L1Map::Small(VecDeque::new()),
            prune_bucket_guard: OutPad { x: [1, 2] },
            hc: OutPad { x: [3, 4] },
            active: true,
        };
        let bytes2 = m1::w(&s897).expect("S897 named");
        assert!(bytes2.windows(18).any(|w| w == b"prune_bucket_guard"));
        assert!(bytes2.windows(6).any(|w| w == b"active"));
    }

    #[test]
    fn serialize_s508_s511_and_s323_skip_rules() {
        let s323_empty = S323 {
            e: None,
            er: OutEr {
                pad: [0; 6],
                len: 0,
            },
        };
        assert_eq!(m1::w(&s323_empty).expect("empty S323"), vec![0x80]);

        let s508 = S508 {
            epoch_values: S499 {
                initial_round: NInitR1(7),
                round_to_val: L1Map::Small(VecDeque::new()),
            },
            period: NPeriod1(100),
            current: vec![],
            n_keep: 5,
            current_round: NCurR1(9),
        };
        let bytes = m1::w(&s508).expect("S508 named");
        assert!(bytes.windows(12).any(|w| w == b"epoch_values"));
        assert!(bytes.windows(13).any(|w| w == b"current_round"));
    }
}
