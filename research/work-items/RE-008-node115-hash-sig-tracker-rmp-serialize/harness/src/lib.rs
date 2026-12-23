#![forbid(unsafe_code)]
#![allow(dead_code)]
pub use base_l1map::{Hash, L1Map};
use serde::{Serialize, Serializer};

#[derive(Serialize)]
pub enum QuorumStatus<V> {
    Q(V),
    N,
}

#[derive(Serialize)]
pub struct ValueState<A, B, S> {
    pub vks: L1Map<A, S>,
    pub hvs: L1Map<B, S>,
}

#[derive(Serialize)]
pub struct UniqueKeyState<V, A, B, S> {
    pub qst: QuorumStatus<V>,
    pub vts: L1Map<V, ValueState<A, B, S>>,
}

#[derive(Serialize)]
#[repr(C)]
pub struct UniqueKeyStateC<V, A, B, S> {
    pub qst: QuorumStatus<V>,
    pub vts: L1Map<V, ValueState<A, B, S>>,
}

#[derive(Serialize)]
pub struct NoopHardQuorumPolicy;

#[derive(Serialize)]
pub struct VoteTrackerInner<P, K, V, A, B, S> {
    pub name: String,
    pub hsc: P,
    pub i: L1Map<K, UniqueKeyState<V, A, B, S>>,
}

#[derive(Serialize)]
pub struct VoteTrackerInnerDirect<P, K, U> {
    pub name: String,
    pub hsc: P,
    pub i: L1Map<K, U>,
}

#[derive(Serialize)]
pub enum NoVoter {}

#[repr(C)]
pub struct B12(pub [u8; 12]);
impl Serialize for B12 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

#[repr(C)]
pub struct B20(pub [u8; 20]);
impl Serialize for B20 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

#[repr(C)]
pub struct B32(pub [u8; 32]);
impl Serialize for B32 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

#[repr(C)]
pub struct B64(pub [u64; 8]);
impl Serialize for B64 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0[0])
    }
}

#[repr(C)]
pub struct B72(pub [u64; 9]);
impl Serialize for B72 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0[0])
    }
}

#[repr(C)]
pub struct B96(pub [u64; 12]);
impl Serialize for B96 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0[0])
    }
}

#[repr(C)]
pub struct B104(pub [u64; 13]);
impl Serialize for B104 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0[0])
    }
}

pub struct UserUsd {
    pub destination: [u8; 20],
    pub usd: u64,
}
impl Serialize for UserUsd {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.usd)
    }
}

#[repr(u32)]
pub enum Tag134 {
    T0 = 0,
    T1 = 1,
    T2 = 2,
    T3 = 3,
    T4 = 4,
    T5 = 5,
    T6 = 6,
    T7 = 7,
    T8 = 8,
    T9 = 9,
    T10 = 10,
    T11 = 11,
    T12 = 12,
    T13 = 13,
    T14 = 14,
    T15 = 15,
    T16 = 16,
    T17 = 17,
    T18 = 18,
    T19 = 19,
    T20 = 20,
    T21 = 21,
    T22 = 22,
    T23 = 23,
    T24 = 24,
    T25 = 25,
    T26 = 26,
    T27 = 27,
    T28 = 28,
    T29 = 29,
    T30 = 30,
    T31 = 31,
    T32 = 32,
    T33 = 33,
    T34 = 34,
    T35 = 35,
    T36 = 36,
    T37 = 37,
    T38 = 38,
    T39 = 39,
    T40 = 40,
    T41 = 41,
    T42 = 42,
    T43 = 43,
    T44 = 44,
    T45 = 45,
    T46 = 46,
    T47 = 47,
    T48 = 48,
    T49 = 49,
    T50 = 50,
    T51 = 51,
    T52 = 52,
    T53 = 53,
    T54 = 54,
    T55 = 55,
    T56 = 56,
    T57 = 57,
    T58 = 58,
    T59 = 59,
    T60 = 60,
    T61 = 61,
    T62 = 62,
    T63 = 63,
    T64 = 64,
    T65 = 65,
    T66 = 66,
    T67 = 67,
    T68 = 68,
    T69 = 69,
    T70 = 70,
    T71 = 71,
    T72 = 72,
    T73 = 73,
    T74 = 74,
    T75 = 75,
    T76 = 76,
    T77 = 77,
    T78 = 78,
    T79 = 79,
    T80 = 80,
    T81 = 81,
    T82 = 82,
    T83 = 83,
    T84 = 84,
    T85 = 85,
    T86 = 86,
    T87 = 87,
    T88 = 88,
    T89 = 89,
    T90 = 90,
    T91 = 91,
    T92 = 92,
    T93 = 93,
    T94 = 94,
    T95 = 95,
    T96 = 96,
    T97 = 97,
    T98 = 98,
    T99 = 99,
    T100 = 100,
    T101 = 101,
    T102 = 102,
    T103 = 103,
    T104 = 104,
    T105 = 105,
    T106 = 106,
    T107 = 107,
    T108 = 108,
    T109 = 109,
    T110 = 110,
    T111 = 111,
    T112 = 112,
    T113 = 113,
    T114 = 114,
    T115 = 115,
    T116 = 116,
    T117 = 117,
    T118 = 118,
    T119 = 119,
    T120 = 120,
    T121 = 121,
    T122 = 122,
    T123 = 123,
    T124 = 124,
    T125 = 125,
    T126 = 126,
    T127 = 127,
    T128 = 128,
    T129 = 129,
    T130 = 130,
    T131 = 131,
    T132 = 132,
    T133 = 133,
}
#[repr(C)]
pub struct V134 {
    pub tag: Tag134,
    pub data: [u64; 29],
}
impl Serialize for V134 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.data[0])
    }
}

pub struct B40(pub [u64; 5]);
impl Serialize for B40 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0[0])
    }
}

/// Quorum policy with two f64 thresholds, keys `q` and `i` (node encoder 0x2758030).
#[derive(Serialize)]
pub struct HardQuorumPolicy {
    pub q: f64,
    pub i: f64,
}

pub struct T72 { pub v: Vec<u8>, pub p: [u64; 6] }
impl Serialize for T72 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let t = std::hint::black_box(self);
        s.serialize_bytes(&t.v)
    }
}
pub struct T72b { pub v: Vec<u8>, pub p: [u64; 6] }
impl Serialize for T72b {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let t = std::hint::black_box(self);
        s.serialize_bytes(&t.v)
    }
}
pub fn ser_f<S: Serializer>(v: &f64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_f64(*v)
}

pub struct M32 { pub v: Vec<u8>, pub p: u64 }
impl Serialize for M32 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let t = std::hint::black_box(self);
        s.serialize_bytes(&t.v)
    }
}

#[derive(Serialize)]
pub struct HardforkHashTracker {
    pub a: B32,
    pub b: u64,
}

#[derive(Serialize)]
pub struct HashSigTracker<T, Q> {
    pub tracker: T,
    pub qrs: Vec<(u64, Q)>,
    pub highest_quorum_height: u64,
    pub htm: M32,
    #[serde(serialize_with = "ser_f")] pub adu: f64,
    pub h: HardforkHashTracker,
}
