#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]

//! Clean-room Rust reconstruction of 10 large first-party Node #115 `abci` (#3923)
//! `rmp_serde` `SerializeStruct` serializers (`+14,670 B` across 5 struct families):
//!
//! 1. `WithdrawalQueue` (2 fields, 2 `L1Map`s): `671 B × 2` (`0x2771e90`, `0x5940170`)
//! 2. `SpotClearinghouse` (14 fields): `1,027 B × 2` (`0x22e6790`, `0x5aefeb0`)
//! 3. `SpotMeta` (14 fields): `1,116 B × 2` (`0x2926290`, `0x5a28380`)
//! 4. `DelayedActions` (6 fields, 3 `L1Map`s, named & cmp0 variants): `1,133 B × 2` (`0x27551c0`, `0x4d74f40`)
//! 5. `AbciState<A>` -> `Box<ExchangeRaw<A>>` (59 fields) -> `Locus` (17 fields) for
//!    `NoopAux` (`A = [u8; 0]`) and `LiveAux` (`A = [u8; 0xb70]`): `3,388 B × 2`
//!    (`0x5480950`, `0x5481900`).

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
use std::io;

#[repr(C)]
pub struct SerState<'a> {
    pub buf: &'a mut Vec<u8>,
    pub pad: [u8; 3],
    pub named: bool,
}

pub enum ValueWriteError {
    InvalidMarkerWrite(io::Error),
    InvalidDataWrite(io::Error),
}

pub enum RmpSerdeErr {
    InvalidValueWrite(ValueWriteError),
    UnknownLength,
    DepthLimitExceeded,
    ExtraUnit,
    Syntax(String),
}

pub enum Marker {
    FixPos(u8),
    U8,
    U16,
    U32,
    U64,
}

impl From<ValueWriteError> for RmpSerdeErr {
    #[inline]
    fn from(e: ValueWriteError) -> Self {
        Self::InvalidValueWrite(e)
    }
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum L1MapIter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

pub struct IterWrap<'a, K, V>(pub L1MapIter<'a, K, V>);

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        match self {
            Self::Small(d) => L1MapIter::Small(d.iter()),
            Self::Large(m) => L1MapIter::Large(m.iter()),
        }
    }

    #[inline]
    pub fn iter_wrap(&self) -> IterWrap<'_, K, V> {
        IterWrap(self.iter())
    }
}

#[inline(never)]
fn write_map_len(ser: &mut SerState<'_>, len: u32) -> Result<Marker, ValueWriteError> {
    black_box((ser, len, 1u8));
    black_box(Ok(Marker::U32))
}

#[inline(never)]
fn write_array_len(ser: &mut SerState<'_>, len: u32) -> Result<Marker, ValueWriteError> {
    black_box((ser, len, 2u8));
    black_box(Ok(Marker::U32))
}

#[inline(never)]
fn write_str(ser: &mut SerState<'_>, s: &str) -> Result<(), ValueWriteError> {
    black_box((ser, s, 3u8));
    black_box(Ok(()))
}

#[inline(never)]
fn write_uint(ser: &mut SerState<'_>, v: u64) -> Result<Marker, ValueWriteError> {
    black_box((ser, v, 4u8));
    black_box(Ok(Marker::U64))
}

#[inline(never)]
fn collect_map_iter<K, V>(ser: &mut SerState<'_>, it: IterWrap<'_, K, V>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map<K, V>(m: &L1Map<K, V>, se: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_iter(se, m.iter_wrap())
}

#[inline(never)]
fn ser_ref_ser<T>(field: &T, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    black_box((field, ser, 1u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_ref<T>(ser: &mut SerState<'_>, field: &T) -> Result<(), RmpSerdeErr> {
    black_box((ser, field, 2u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_u8(ser: &mut SerState<'_>, v: u8) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 3u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_bool(ser: &mut SerState<'_>, v: bool) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 4u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_unit(ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    black_box((ser, 5u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_opt_u64(ser: &mut SerState<'_>, v: Option<u64>) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 6u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_ref<T>(ser: &mut SerState<'_>, key: &str, field: &T) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, field, 7u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_u64(ser: &mut SerState<'_>, key: &str, v: u64) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 8u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_bool(ser: &mut SerState<'_>, key: &str, v: bool) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 9u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_f64(ser: &mut SerState<'_>, key: &str, v: f64) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 10u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_opt_u64(ser: &mut SerState<'_>, key: &str, v: Option<u64>) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 11u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_u64_f64(ser: &mut SerState<'_>, key: &str, v: (u64, f64)) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 12u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_fixed_key_u64(ser: &mut SerState<'_>, key: &[u8; 4], v: u64) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 13u8));
    black_box(Ok(()))
}

pub struct Compound<'a, 'b> {
    se: &'a mut SerState<'b>,
}

impl<'a, 'b> Compound<'a, 'b> {
    #[inline]
    fn begin(se: &'a mut SerState<'b>, len: u32) -> Result<Self, RmpSerdeErr> {
        if se.named {
            write_map_len(se, len)?;
        } else {
            write_array_len(se, len)?;
        }
        Ok(Compound { se })
    }

    #[inline]
    fn ser_key(&mut self, key: &'static str) -> Result<(), RmpSerdeErr> {
        if !self.se.named {
            return Ok(());
        }
        write_str(self.se, key)?;
        Ok(())
    }

    #[inline]
    fn ser_key_cmp0(&mut self, key: &'static str) -> Result<(), RmpSerdeErr> {
        if self.se.named {
            write_str(self.se, key)?;
        }
        Ok(())
    }

    #[inline]
    fn field_u64_hoist(&mut self, key: &'static str, val: &u64) -> Result<(), RmpSerdeErr> {
        let v = *val;
        self.ser_key(key)?;
        write_uint(self.se, v)?;
        Ok(())
    }

    #[inline]
    fn field_bool_hoist(&mut self, key: &'static str, val: &bool) -> Result<(), RmpSerdeErr> {
        let v = *val;
        self.ser_key(key)?;
        ser_ser_bool(self.se, v)
    }

    #[inline]
    fn field_ref_ser<T>(&mut self, key: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ref_ser(val, self.se)
    }

    #[inline]
    fn field_ser_ref<T>(&mut self, key: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ser_ref(self.se, val)
    }

    #[inline]
    fn field_key_ref<T>(&mut self, key: &'static str, tag: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_key_ref(self.se, tag, val)
    }

    #[inline]
    fn field_l1map<K, V>(&mut self, key: &'static str, m: &L1Map<K, V>) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        serialize_l1map(m, self.se)
    }

    #[inline]
    fn field_l1map_cmp0<K, V>(&mut self, key: &'static str, m: &L1Map<K, V>) -> Result<(), RmpSerdeErr> {
        self.ser_key_cmp0(key)?;
        serialize_l1map(m, self.se)
    }

    #[inline]
    fn field_ser<T>(
        &mut self,
        key: &'static str,
        val: &T,
        f: impl FnOnce(&T, &mut SerState<'_>) -> Result<(), RmpSerdeErr>,
    ) -> Result<(), RmpSerdeErr> {
        self.ser_key_cmp0(key)?;
        f(val, self.se)
    }

    #[inline]
    fn end(self) -> Result<(), RmpSerdeErr> {
        Ok(())
    }
}

// =========================================================================
// Family 1 (671 B x 2): WithdrawalQueue (0x2771e90, 0x5940170)
// =========================================================================
#[repr(C)]
pub struct WithdrawalQueue {
    pub queue: L1Map<[u8; 40], ()>,
    pub user_to_total_withdrawal: L1Map<[u8; 40], ()>,
}

#[inline(never)]
pub fn ser_withdrawal_queue_671(s: &WithdrawalQueue, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 2)?;
    state.field_l1map("queue", &s.queue)?;
    state.field_l1map("user_to_total_withdrawal", &s.user_to_total_withdrawal)?;
    state.end()
}

// =========================================================================
// Family 2 (1,027 B x 2): SpotClearinghouse (0x22e6790, 0x5aefeb0)
// =========================================================================
#[repr(C)]
pub struct SpotClearinghouse {
    pub opt_f: Option<u64>,                  // +0x00..0x10
    pub meta: [u8; 0x360],                   // +0x10..0x370
    pub user_states: [u8; 0x48],             // +0x370..0x3b8
    pub f_3b8: [u8; 0x118],                  // +0x3b8..0x4d0
    pub daily_vlms: L1Map<[u8; 24], ()>,     // +0x4d0..0x4f0
    pub token_to_genesis: [u8; 0x20],        // +0x4f0..0x510
    pub token_to_max_supply: [u8; 0x20],     // +0x510..0x530
    pub f_530: [u8; 0x20],                   // +0x530..0x550
    pub f_550: [u8; 0x20],                   // +0x550..0x570
    pub f_570: [u8; 0x20],                   // +0x570..0x590
    pub f_590: [u8; 0x20],                   // +0x590..0x5b0
    pub f_5b0: [u8; 0x18],                   // +0x5b0..0x5c8
    pub f_5c8: [u8; 0x18],                   // +0x5c8..0x5e0
    pub f_5e0: [u8; 0x20],                   // +0x5e0..0x600
}

#[inline(never)]
pub fn ser_spot_clearinghouse_1027(s: &SpotClearinghouse, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 14)?;
    state.field_ref_ser("meta", &s.meta)?;
    state.field_ser_ref("user_states", &s.user_states)?;
    state.field_l1map("daily_exchange_scaled_and_raw_vlms", &s.daily_vlms)?;
    state.field_ref_ser("token_to_genesis", &s.token_to_genesis)?;
    state.field_ref_ser("token_to_max_supply", &s.token_to_max_supply)?;
    ser_ser_ref(state.se, &s.f_530)?;
    ser_ser_opt_u64(state.se, s.opt_f)?;
    ser_ser_ref(state.se, &s.f_5c8)?;
    ser_ser_ref(state.se, &s.f_550)?;
    ser_ser_ref(state.se, &s.f_5b0)?;
    ser_ser_ref(state.se, &s.f_5e0)?;
    ser_ser_ref(state.se, &s.f_570)?;
    ser_ser_ref(state.se, &s.f_590)?;
    ser_ser_ref(state.se, &s.f_3b8)?;
    state.end()
}

// =========================================================================
// Family 3 (1,116 B x 2): SpotMeta (0x2926290, 0x5a28380)
// =========================================================================
#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: [u8; 0x18],                 // +0x00
    pub token_infos: [u8; 0x18],                // +0x18
    pub canonical_tokens2: [u8; 0x18],          // +0x30
    pub f_048: [u8; 0x1d8],                     // +0x48..0x220
    pub f_220: [u8; 0x48],                      // +0x220..0x268
    pub token_id_to_token: L1Map<[u8; 24], ()>, // +0x268..0x288
    pub f_288: [u8; 0x20],                      // +0x288
    pub f_2a8: [u8; 0x20],                      // +0x2a8
    pub f_2c8: [u8; 0x20],                      // +0x2c8
    pub f_2e8: [u8; 0x20],                      // +0x2e8
    pub f_308: [u8; 0x20],                      // +0x308
    pub f_328: [u8; 0x18],                      // +0x328
    pub f_340: [u8; 0x18],                      // +0x340
    pub allow_dup: bool,                        // +0x358
}

#[inline(never)]
pub fn ser_spot_meta_1116(s: &SpotMeta, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 14)?;
    state.field_ser_ref("spot_infos", &s.spot_infos)?;
    state.field_key_ref("token_infos", "TokenInfos", &s.token_infos)?;
    state.field_l1map("token_id_to_token", &s.token_id_to_token)?;
    state.field_ser_ref("canonical_tokens2", &s.canonical_tokens2)?;
    state.field_bool_hoist("allow_duplicate_token_names", &s.allow_dup)?;
    ser_ser_ref(state.se, &s.f_288)?;
    ser_key_ref(state.se, "liquid_base_tokens", &s.f_328)?;
    ser_ser_ref(state.se, &s.f_2a8)?;
    ser_ser_ref(state.se, &s.f_2c8)?;
    ser_key_ref(state.se, "liquid_quote_tokens", &s.f_340)?;
    ser_ser_ref(state.se, &s.f_2e8)?;
    ser_ser_ref(state.se, &s.f_048)?;
    ser_ser_ref(state.se, &s.f_308)?;
    ser_ser_ref(state.se, &s.f_220)?;
    state.end()
}

// =========================================================================
// Family 4 (1,133 B x 2): DelayedActions (0x27551c0, 0x4d74f40)
// =========================================================================
#[repr(C)]
pub struct DelayedActions {
    pub delayed_actions: L1Map<[u8; 40], ()>,           // +0x00
    pub user_to_n_delayed_actions: L1Map<[u8; 32], ()>, // +0x20
    pub ldb: L1Map<[u8; 32], ()>,                       // +0x40
    pub n_total_delayed_actions: u64,                   // +0x60
    pub max_n_delayed_actions: u64,                     // +0x68
    pub delay_scale: f64,                               // +0x70
}

#[inline(never)]
pub fn ser_delayed_actions_1133_named(s: &DelayedActions, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 6)?;
    state.field_l1map("delayed_actions", &s.delayed_actions)?;
    state.field_l1map("user_to_n_delayed_actions", &s.user_to_n_delayed_actions)?;
    state.field_l1map("ldb", &s.ldb)?;
    state.field_u64_hoist("n_total_delayed_actions", &s.n_total_delayed_actions)?;
    state.field_u64_hoist("max_n_delayed_actions", &s.max_n_delayed_actions)?;
    ser_key_f64(state.se, "delay_scale", s.delay_scale)?;
    state.end()
}

#[inline(never)]
pub fn ser_delayed_actions_1133_cmp0(s: &DelayedActions, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 6)?;
    state.field_l1map_cmp0("delayed_actions", &s.delayed_actions)?;
    state.field_l1map_cmp0("user_to_n_delayed_actions", &s.user_to_n_delayed_actions)?;
    state.field_l1map_cmp0("ldb", &s.ldb)?;
    state.field_u64_hoist("n_total_delayed_actions", &s.n_total_delayed_actions)?;
    state.field_u64_hoist("max_n_delayed_actions", &s.max_n_delayed_actions)?;
    ser_key_f64(state.se, "delay_scale", s.delay_scale)?;
    state.end()
}

// =========================================================================
// Family 5 (3,388 B x 2): AbciState<A> -> Box<ExchangeRaw<A>> -> Locus
//   - NoopAux (A = [u8; 0]):     0x5480950
//   - LiveAux (A = [u8; 0xb70]): 0x5481900
// =========================================================================
#[repr(C)]
pub struct ExchangeRaw<A> {
    pub f0000: [u8; 0x80],      // 0x0000
    pub f0080: [u8; 0x5f0],     // 0x0080
    pub f0670: [u8; 0x150],     // 0x0670
    pub aux_pad: A,             // 0x07c0 (0 B for NoopAux, 0xb70 B for LiveAux)
    pub f07c0: [u8; 0x18],      // 0x07c0 / 0x1330
    pub f07d8: [u8; 0x190],     // 0x07d8 / 0x1348
    pub f0968: [u8; 0x48],      // 0x0968 / 0x14d8
    pub f09b0: [u8; 0x48],      // 0x09b0 / 0x1520
    pub f09f8: [u8; 0x20],      // 0x09f8 / 0x1568
    pub f0a18: [u8; 0x20],      // 0x0a18 / 0x1588
    pub f0a38: [u8; 0x40],      // 0x0a38 / 0x15a8
    pub f0a78: [u8; 0x100],     // 0x0a78 / 0x15e8
    pub f0b78: [u8; 0x18],      // 0x0b78 / 0x16e8
    pub u0b90: u64,             // 0x0b90 / 0x1700
    pub b0b98: bool,            // 0x0b98 / 0x1708
    pub b0b99: u8,              // 0x0b99 / 0x1709
    pub b0b9a: u8,              // 0x0b9a / 0x170a
    pub _p0: [u8; 5],
    pub f0ba0: [u8; 0x1e8],     // 0x0ba0 / 0x1710
    pub f0d88: [u8; 0x360],     // 0x0d88 / 0x18f8
    pub o10e8: Option<u64>,     // 0x10e8 / 0x1c58
    pub o10f8: Option<u64>,     // 0x10f8 / 0x1c68
    pub f1108: [u8; 0x26d8],    // 0x1108..0x37e0
    pub p37e0: (u64, f64),      // 0x37e0 / 0x4350
    pub f37f0: [u8; 0x40],      // 0x37f0
    pub f3830: [u8; 0x28],      // 0x3830
    pub f3858: [u8; 0xb0],      // 0x3858
    pub f3908: [u8; 0xf8],      // 0x3908 / 0x4478
    pub f3a00: [u8; 0x40],      // 0x3a00
    pub f3a40: [u8; 0x40],      // 0x3a40
    pub f3a80: [u8; 0x40],      // 0x3a80
    pub f3ac0: [u8; 0x18],      // 0x3ac0
    pub f3ad8: [u8; 0x18],      // 0x3ad8
    pub f3af0: [u8; 0x168],     // 0x3af0
    pub f3c58: [u8; 0x90],      // 0x3c58
    pub f3ce8: [u8; 0x58],      // 0x3ce8
    pub f3d40: [u8; 0x38],      // 0x3d40
    pub f3d78: [u8; 0x20],      // 0x3d78
    pub f3d98: [u8; 0xb8],      // 0x3d98
    pub f3e50: [u8; 0xb8],      // 0x3e50
    pub f3f08: [u8; 0x80],      // 0x3f08
    pub f3f88: [u8; 0x20],      // 0x3f88
    pub f3fa8: [u8; 0x20],      // 0x3fa8
    pub f3fc8: [u8; 0x30],      // 0x3fc8
    pub f3ff8: [u8; 0x20],      // 0x3ff8
    pub f4018: [u8; 0x20],      // 0x4018
    pub f4038: [u8; 0x20],      // 0x4038
    pub f4058: [u8; 0x48],      // 0x4058
    pub f40a0: [u8; 0x20],      // 0x40a0
    pub f40c0: [u8; 0x78],      // 0x40c0
    pub f4138: [u8; 0x20],      // 0x4138
    pub f4158: [u8; 0x10],      // 0x4158
    pub f4168: [u8; 0x10],      // 0x4168
    pub f4178: [u8; 0x10],      // 0x4178
    pub f4188: [u8; 0x10],      // 0x4188
    pub f4198: [u8; 0x10],      // 0x4198
    pub f41a8: [u8; 0x30],      // 0x41a8
    pub f41d8: [u8; 0x10],      // 0x41d8
    pub f41e8: [u8; 0x18],      // 0x41e8
    pub f4200: [u8; 0x20],      // 0x4200
    pub d4220: f64,             // 0x4220
    pub u4228: u64,             // 0x4228
    pub u4230: u64,             // 0x4230
    pub d4238: f64,             // 0x4238
    pub f4240: [u8; 0x10],      // 0x4240
    pub f4250: [u8; 0x18],      // 0x4250
    pub u4268: u64,             // 0x4268
    pub u4270: u64,             // 0x4270
    pub _p1: [u8; 0x10],        // 0x4278..0x4288
    pub f4288: [u8; 0xc],       // 0x4288
    pub f4294: [u8; 0xc],       // 0x4294
    pub f42a0: [u8; 0xc],       // 0x42a0
    pub b42ac: bool,            // 0x42ac
    pub b42ad: bool,            // 0x42ad
    pub b42ae: bool,            // 0x42ae
    pub b42af: bool,            // 0x42af
    pub f42b0: [u8; 0x10],      // 0x42b0
}

static FIXED_K: [u8; 4] = *b"abcd";

#[inline]
fn ser_locus<A>(s: &ExchangeRaw<A>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 0x11)?;
    st.field_ref_ser("ctx", &s.f0000)?;
    st.field_key_ref("cls", "12345678901234", &s.f07c0)?;
    st.field_ref_ser("spt", &s.f0080)?;
    ser_ser_ref(st.se, &s.f07d8)?;
    st.field_ser_ref("f16", &s.f0968)?;
    ser_ser_u8(st.se, s.b0b9a)?;
    ser_key_bool(st.se, "k18", s.b0b98)?;
    ser_ser_ref(st.se, &s.f09f8)?;
    ser_ser_ref(st.se, &s.f0670)?;
    ser_key_ref(st.se, "k21", &s.f0b78)?;
    ser_ser_ref(st.se, &s.f0a78)?;
    ser_ser_ref(st.se, &s.f09b0)?;
    ser_ser_ref(st.se, &s.f0a18)?;
    ser_ser_u8(st.se, s.b0b99)?;
    ser_key_u64(st.se, "k26", s.u0b90)?;
    ser_ser_ref(st.se, &s.f0a38)?;
    ser_ser_unit(st.se)?;
    st.end()
}

#[inline]
fn ser_exchange<A>(s: &ExchangeRaw<A>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 0x3b)?;
    st.field_ser("locus", s, ser_locus)?;
    st.field_key_ref("123456789", "12345678", &s.f3ac0)?;
    st.field_key_ref("1234567890", "12345", &s.f3ad8)?;
    st.field_ref_ser("1234567890123", &s.f3af0)?;
    st.field_ref_ser("123456789012345678901234", &s.f4158)?;
    ser_key_ref(st.se, "12345678901234567890", &s.f4168)?;
    ser_ser_ref(st.se, &s.f3c58)?;
    ser_key_ref(st.se, "1234567890123456789", &s.f41e8)?;
    ser_ser_ref(st.se, &s.f0ba0)?;
    ser_ser_ref(st.se, &s.f3f08)?;
    ser_ser_ref(st.se, &s.f0d88)?;
    ser_ser_ref(st.se, &s.f4200)?;
    ser_key_f64(st.se, "123456789012345678901234567890", s.d4220)?;
    ser_key_opt_u64(st.se, "12345678901234567890123", s.o10e8)?;
    ser_key_ref(st.se, "123456789012345678901234567890123456789012345678901", &s.f4178)?;
    ser_key_ref(st.se, "a2345678901234567890", &s.f4288)?;
    ser_key_ref(st.se, "b2345678901234567890", &s.f4294)?;
    ser_fixed_key_u64(st.se, &FIXED_K, s.u4228)?;
    ser_ser_ref(st.se, &s.f3ce8)?;
    ser_ser_ref(st.se, &s.f3f88)?;
    ser_key_ref(st.se, "123456789012345678901234567890123456", &s.f4188)?;
    ser_ser_ref(st.se, &s.f3fa8)?;
    ser_ser_ref(st.se, &s.f3fc8)?;
    ser_key_bool(st.se, "1234567890123", s.b42ac)?;
    ser_key_u64(st.se, "123456789012345", s.u4230)?;
    ser_key_f64(st.se, "123456789012345678901234567890123", s.d4238)?;
    ser_ser_opt_u64(st.se, s.o10f8)?;
    ser_ser_ref(st.se, &s.f4240)?;
    ser_key_ref(st.se, "12345678901234567890123456", &s.f3a00)?;
    ser_key_ref(st.se, "a2345678901234567890123", &s.f3a40)?;
    ser_key_ref(st.se, "1234567890123456789012345678", &s.f3a80)?;
    ser_ser_ref(st.se, &s.f1108)?;
    ser_ser_ref(st.se, &s.f3d40)?;
    ser_key_ref(st.se, "b2345678901234567890123", &s.f4198)?;
    ser_ser_ref(st.se, &s.f3ff8)?;
    ser_ser_ref(st.se, &s.f4018)?;
    ser_ser_ref(st.se, &s.f4038)?;
    ser_key_u64_f64(st.se, "c234567890123456789012345678", s.p37e0)?;
    ser_key_bool(st.se, "12345678901", s.b42ad)?;
    ser_ser_ref(st.se, &s.f4058)?;
    ser_ser_ref(st.se, &s.f40a0)?;
    ser_ser_ref(st.se, &s.f40c0)?;
    ser_ser_ref(st.se, &s.f41a8)?;
    ser_key_ref(st.se, "123456789012345678901234", &s.f41d8)?;
    ser_ser_ref(st.se, &s.f4250)?;
    ser_key_ref(st.se, "k77", &s.f42a0)?;
    ser_key_bool(st.se, "a234567890123", s.b42ae)?;
    ser_key_u64(st.se, "1234567890123456789012345678901", s.u4268)?;
    ser_ser_ref(st.se, &s.f37f0)?;
    ser_key_ref(st.se, "a234567890123456789012345678901", &s.f4138)?;
    ser_key_bool(st.se, "c2345678901234567890123", s.b42af)?;
    ser_ser_ref(st.se, &s.f3830)?;
    ser_ser_ref(st.se, &s.f3d78)?;
    ser_ser_ref(st.se, &s.f3858)?;
    ser_ser_ref(st.se, &s.f42b0)?;
    ser_key_u64(st.se, "k87", s.u4270)?;
    ser_ser_ref(st.se, &s.f3d98)?;
    ser_ser_ref(st.se, &s.f3e50)?;
    ser_ser_ref(st.se, &s.f3908)?;
    st.end()
}

#[repr(C)]
pub struct AbciStateBox<A> {
    pub exchange: Box<ExchangeRaw<A>>,
}

#[inline(always)]
fn ser_abci_state_gen<A>(s: &AbciStateBox<A>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 1)?;
    st.field_ser("exchange", &s.exchange, |ex, se| ser_exchange(ex, se))?;
    st.end()
}

#[inline(never)]
pub fn ser_abci_state_noop_3388(s: &AbciStateBox<[u8; 0]>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    ser_abci_state_gen(s, ser)
}

#[inline(never)]
pub fn ser_abci_state_live_3388(s: &AbciStateBox<[u8; 0xb70]>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    ser_abci_state_gen(s, ser)
}

/// Keep dynamic `&str` arguments live across all private `ser_key_*` helpers so
/// single-CGU dead-argument elimination does not strip key parameters.
pub fn keep_dynamic_keys(
    ex: &ExchangeRaw<[u8; 0]>,
    ser: &mut SerState<'_>,
    k: &str,
    u: u64,
    f: f64,
    b: bool,
    o: Option<u64>,
    p: (u64, f64),
    fk: &[u8; 4],
) {
    let _ = black_box(ser_key_ref(ser, k, &ex.f4138));
    let _ = black_box(ser_key_u64(ser, k, u));
    let _ = black_box(ser_key_bool(ser, k, b));
    let _ = black_box(ser_key_f64(ser, k, f));
    let _ = black_box(ser_key_opt_u64(ser, k, o));
    let _ = black_box(ser_key_u64_f64(ser, k, p));
    let _ = black_box(ser_fixed_key_u64(ser, fk, u));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_state(buf: &mut Vec<u8>, named: bool) -> SerState<'_> {
        SerState { buf, pad: [0; 3], named }
    }

    #[test]
    fn test_withdrawal_queue_and_delayed_actions_layouts() {
        let wq = WithdrawalQueue {
            queue: L1Map::Small(VecDeque::new()),
            user_to_total_withdrawal: L1Map::Large(BTreeMap::new()),
        };
        let mut buf = Vec::new();
        assert!(ser_withdrawal_queue_671(&wq, &mut mk_state(&mut buf, true)).is_ok());
        assert!(ser_withdrawal_queue_671(&wq, &mut mk_state(&mut buf, false)).is_ok());

        let da = DelayedActions {
            delayed_actions: L1Map::Small(VecDeque::new()),
            user_to_n_delayed_actions: L1Map::Large(BTreeMap::new()),
            ldb: L1Map::Small(VecDeque::new()),
            n_total_delayed_actions: 7,
            max_n_delayed_actions: 100,
            delay_scale: 1.5,
        };
        assert!(ser_delayed_actions_1133_named(&da, &mut mk_state(&mut buf, true)).is_ok());
        assert!(ser_delayed_actions_1133_cmp0(&da, &mut mk_state(&mut buf, false)).is_ok());
    }

    #[test]
    fn test_spot_clearinghouse_and_spot_meta() {
        let sc = SpotClearinghouse {
            opt_f: Some(42),
            meta: [0; 0x360],
            user_states: [0; 0x48],
            f_3b8: [0; 0x118],
            daily_vlms: L1Map::Small(VecDeque::new()),
            token_to_genesis: [0; 0x20],
            token_to_max_supply: [0; 0x20],
            f_530: [0; 0x20],
            f_550: [0; 0x20],
            f_570: [0; 0x20],
            f_590: [0; 0x20],
            f_5b0: [0; 0x18],
            f_5c8: [0; 0x18],
            f_5e0: [0; 0x20],
        };
        let sm = SpotMeta {
            spot_infos: [0; 0x18],
            token_infos: [0; 0x18],
            canonical_tokens2: [0; 0x18],
            f_048: [0; 0x1d8],
            f_220: [0; 0x48],
            token_id_to_token: L1Map::Large(BTreeMap::new()),
            f_288: [0; 0x20],
            f_2a8: [0; 0x20],
            f_2c8: [0; 0x20],
            f_2e8: [0; 0x20],
            f_308: [0; 0x20],
            f_328: [0; 0x18],
            f_340: [0; 0x18],
            allow_dup: true,
        };
        let mut buf = Vec::new();
        assert!(ser_spot_clearinghouse_1027(&sc, &mut mk_state(&mut buf, true)).is_ok());
        assert!(ser_spot_meta_1116(&sm, &mut mk_state(&mut buf, true)).is_ok());
    }

    #[test]
    fn test_abci_state_aux_offset_delta() {
        assert_eq!(
            std::mem::size_of::<ExchangeRaw<[u8; 0xb70]>>() - std::mem::size_of::<ExchangeRaw<[u8; 0]>>(),
            0xb70
        );
    }
}
