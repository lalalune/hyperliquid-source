#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]

//! Clean-room Rust reconstruction of 8 unregistered Node #115 `abci` (#3923)
//! `rmp_serde` 3rd-writer `Compound::serialize_field<Struct>` FDEs (`+6,813 B`
//! across 7 first-party struct families):
//!
//! 1. `Msc12` (`msc`, 12 fields, 1 `L1Map` + `Option<f64>`): `1,111 B` (`0x3d2f090`)
//! 2. `MultiSigTracker` (`multi_sig_tracker`, 1 `L1Map` stride 56): `469 B` (`0x3d31f50`)
//! 3. `Soh` (`soh`, 5 fields): `552 B` (`0x3d33340`)
//! 4. `Outr` (`outr`, 21 fields): `1,245 B` (`0x3d33cc0`)
//! 5. `ValidatorL1StreamTracker` (`validator_l1_stream_tracker`, 1 field): `272 B` (`0x3d34590`)
//! 6. `ActionDelayer` (`action_delayer`, 6 fields, 3 `L1Map`s): `1,110 B` (`0x3d36020`)
//! 7. `Ctr` (`ctr`, 8 `skip_serializing_if` fields): `1,027 B x 2` (`0x3d36b70`, `0x5679120`)

use std::cell::Cell;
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
fn outlined_vd_iter_32(d: &VecDeque<([u8; 32], ())>) -> vec_deque::Iter<'_, ([u8; 32], ())> {
    black_box(d.iter())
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
fn write_nil(ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    black_box((ser, 5u8));
    black_box(Ok(()))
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
fn ser_ser_f64(ser: &mut SerState<'_>, v: f64) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 3u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_bool(ser: &mut SerState<'_>, v: bool) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 4u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_u64(ser: &mut SerState<'_>, key: &str, v: u64) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 5u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_bool(ser: &mut SerState<'_>, key: &str, v: bool) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 6u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_f64(ser: &mut SerState<'_>, key: &str, v: f64) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 7u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_ref<T>(ser: &mut SerState<'_>, key: &str, field: &T) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, field, 8u8));
    black_box(Ok(()))
}

#[inline(never)]
fn is_empty_ac(ac: &[u8; 0xc8]) -> bool {
    black_box(ac);
    black_box(false)
}

#[inline(never)]
fn ser_ser_u64_spec(se: &mut SerState<'_>, v: u64) -> Result<(), RmpSerdeErr> {
    black_box((se, v, 12u8));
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

    #[inline(always)]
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

    #[inline(always)]
    fn field_u64_cell(&mut self, key: &'static str, val: &Cell<u64>) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        write_uint(self.se, val.get())?;
        Ok(())
    }

    #[inline(always)]
    fn field_u64_hoist(&mut self, key: &'static str, val: &u64) -> Result<(), RmpSerdeErr> {
        let v = *val;
        self.ser_key(key)?;
        write_uint(self.se, v)?;
        Ok(())
    }

    #[inline]
    fn field_f64_hoist(&mut self, key: &'static str, val: &f64) -> Result<(), RmpSerdeErr> {
        let v = *val;
        self.ser_key(key)?;
        ser_ser_f64(self.se, v)
    }

    #[inline(always)]
    fn field_bool_hoist(&mut self, key: &'static str, val: &bool) -> Result<(), RmpSerdeErr> {
        let v = *val;
        self.ser_key(key)?;
        ser_ser_bool(self.se, v)
    }

    #[inline(always)]
    fn field_ref_ser<T>(&mut self, key: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ref_ser(val, self.se)
    }

    #[inline]
    fn field_ser_ref<T>(&mut self, key: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ser_ref(self.se, val)
    }

    #[inline(always)]
    fn field_opt_f64_cmp0(&mut self, key: &'static str, opt: &OptF64) -> Result<(), RmpSerdeErr> {
        self.ser_key_cmp0(key)?;
        if opt.tag == 1 {
            ser_ser_f64(self.se, opt.val)
        } else {
            write_nil(self.se)
        }
    }

    #[inline]
    fn field_l1map_cmp0<K, V>(&mut self, key: &'static str, m: &L1Map<K, V>) -> Result<(), RmpSerdeErr> {
        self.ser_key_cmp0(key)?;
        serialize_l1map(m, self.se)
    }

    #[inline]
    fn field_l1map_cmp0_out32(&mut self, key: &'static str, m: &L1Map<[u8; 32], ()>) -> Result<(), RmpSerdeErr> {
        self.ser_key_cmp0(key)?;
        let it = match m {
            L1Map::Small(d) => L1MapIter::Small(outlined_vd_iter_32(d)),
            L1Map::Large(bm) => L1MapIter::Large(bm.iter()),
        };
        collect_map_iter(self.se, IterWrap(it))
    }
}

// =========================================================================
// Family 1 (272 B): ValidatorL1StreamTracker (0x3d34590)
// =========================================================================
#[repr(C)]
pub struct RiskFreeRate(pub [u64; 1]);

#[inline(never)]
fn ser_field_validator_l1_stream_tracker(
    se: &mut SerState<'_>,
    val: &RiskFreeRate,
) -> Result<(), RmpSerdeErr> {
    if se.named {
        write_str(se, "validator_l1_stream_tracker")?;
    }
    let mut st = Compound::begin(se, 1)?;
    st.field_ref_ser("risk_free_rate", val)?;
    Ok(())
}

// =========================================================================
// Family 2 (552 B): Soh (0x3d33340)
// =========================================================================
#[repr(C)]
pub struct Soh {
    pub sots: [u64; 9],
    pub sotq: [u64; 9],
    pub sqts: [u64; 9],
    pub sqp: [u64; 4],
    pub sqpq: [u64; 4],
}

#[inline(never)]
fn ser_field_soh(se: &mut SerState<'_>, val: &Soh) -> Result<(), RmpSerdeErr> {
    if se.named {
        write_str(se, "soh")?;
    }
    let mut st = Compound::begin(se, 5)?;
    st.field_ser_ref("sots", &val.sots)?;
    st.field_ser_ref("sotq", &val.sotq)?;
    st.field_ser_ref("sqts", &val.sqts)?;
    st.field_ser_ref("sqp", &val.sqp)?;
    st.field_ser_ref("sqpq", &val.sqpq)?;
    Ok(())
}

// =========================================================================
// Family 3 (1,245 B): Outr (0x3d33cc0)
// =========================================================================
#[repr(C)]
pub struct Outr {
    pub f00: [u8; 0x48],
    pub f48: [u8; 0x48],
    pub f90: [u8; 0x48],
    pub fd8: [u8; 0x48],
    pub f120: [u8; 0x20],
    pub f140: [u8; 0x20],
    pub nou: Cell<u64>,
    pub nqu: Cell<u64>,
    pub fs: f64,
    pub ndo: u64,
    pub u180: u64,
    pub u188: u64,
    pub u190: u64,
    pub u198: u64,
    pub u1a0: u64,
    pub u1a8: u64,
    pub u1b0: u64,
    pub r1b8: [u8; 0x18],
    pub l: bool,
    pub b1d1: bool,
    pub b1d2: bool,
    pub _pad: [u8; 5],
}

#[inline(never)]
fn ser_field_outr(se: &mut SerState<'_>, val: &Outr) -> Result<(), RmpSerdeErr> {
    if se.named {
        write_str(se, "outr")?;
    }
    let mut st = Compound::begin(se, 21)?;
    st.field_u64_cell("nou", &val.nou)?;
    st.field_u64_cell("nqu", &val.nqu)?;
    st.field_f64_hoist("fs", &val.fs)?;
    st.field_bool_hoist("l", &val.l)?;
    st.field_u64_hoist("ndo", &val.ndo)?;
    ser_key_u64(st.se, "mut", val.u180)?;
    ser_key_bool(st.se, "uoa", val.b1d1)?;
    ser_key_u64(st.se, "mdo", val.u188)?;
    ser_key_u64(st.se, "mndm", val.u190)?;
    ser_key_u64(st.se, "aod", val.u198)?;
    ser_key_u64(st.se, "ent", val.u1a0)?;
    ser_key_u64(st.se, "emd0", val.u1a8)?;
    ser_key_u64(st.se, "emd1", val.u1b0)?;
    ser_key_bool(st.se, "flg", val.b1d2)?;
    ser_ser_ref(st.se, &val.f120)?;
    ser_ser_ref(st.se, &val.f140)?;
    ser_key_ref(st.se, "k18", &val.r1b8)?;
    ser_ser_ref(st.se, &val.f00)?;
    ser_ser_ref(st.se, &val.f48)?;
    ser_ser_ref(st.se, &val.f90)?;
    ser_ser_ref(st.se, &val.fd8)?;
    Ok(())
}

// =========================================================================
// Family 4 (1,110 B): ActionDelayer (0x3d36020)
// =========================================================================
#[repr(C)]
pub struct ActionDelayer {
    pub delayed_actions: L1Map<[u8; 40], ()>,
    pub user_to_n_delayed_actions: L1Map<[u8; 32], ()>,
    pub ldb: L1Map<[u8; 32], ()>,
    pub n_total_delayed_actions: u64,
    pub max_n_delayed_actions: u64,
    pub delay_scale: f64,
}

#[inline(never)]
fn ser_field_action_delayer(se: &mut SerState<'_>, val: &ActionDelayer) -> Result<(), RmpSerdeErr> {
    if se.named {
        write_str(se, "action_delayer")?;
    }
    let mut st = Compound::begin(se, 6)?;
    st.field_l1map_cmp0("delayed_actions", &val.delayed_actions)?;
    st.field_l1map_cmp0("user_to_n_delayed_actions", &val.user_to_n_delayed_actions)?;
    st.field_l1map_cmp0_out32("ldb", &val.ldb)?;
    st.field_u64_hoist("n_total_delayed_actions", &val.n_total_delayed_actions)?;
    st.field_u64_hoist("max_n_delayed_actions", &val.max_n_delayed_actions)?;
    ser_key_f64(st.se, "delay_scale", val.delay_scale)?;
    Ok(())
}

// =========================================================================
// Family 5 (1,027 B x 2): Ctr (0x3d36b70, 0x5679120)
// =========================================================================
#[repr(C)]
pub struct Ctr {
    pub ac: [u8; 0xc8],
    pub tn: u64,
    pub vn: u64,
    pub tc: u64,
    pub sc: u64,
    pub to: u64,
    pub so: u64,
    pub ad: u64,
}

#[inline(never)]
fn ser_field_ctr(se: &mut SerState<'_>, val: &Ctr) -> Result<(), RmpSerdeErr> {
    if se.named {
        write_str(se, "ctr")?;
    }
    let len = 0u32
        + if val.tn == 0 { 0 } else { 1 }
        + if val.vn == 0 { 0 } else { 1 }
        + if val.tc == 0 { 0 } else { 1 }
        + if val.sc == 0 { 0 } else { 1 }
        + if val.to == 0 { 0 } else { 1 }
        + if val.so == 0 { 0 } else { 1 }
        + if is_empty_ac(&val.ac) { 0 } else { 1 }
        + if val.ad == 0 { 0 } else { 1 };
    let mut st = Compound::begin(se, len)?;
    if val.tn != 0 {
        st.field_u64_hoist("tn", &val.tn)?;
    }
    if val.vn != 0 {
        st.field_u64_hoist("vn", &val.vn)?;
    }
    if val.tc != 0 {
        st.field_u64_hoist("tc", &val.tc)?;
    }
    if val.sc != 0 {
        st.field_u64_hoist("sc", &val.sc)?;
    }
    if val.to != 0 {
        st.field_u64_hoist("to", &val.to)?;
    }
    if val.so != 0 {
        st.field_u64_hoist("so", &val.so)?;
    }
    if !is_empty_ac(&val.ac) {
        st.field_ref_ser("ac", &val.ac)?;
    }
    if val.ad != 0 {
        st.field_u64_hoist("ad", &val.ad)?;
    }
    Ok(())
}

// =========================================================================
// Family 6 (469 B): MultiSigTracker (0x3d31f50)
// =========================================================================
#[repr(C)]
pub struct MultiSigTracker {
    pub user_to_multi_sig_signers: L1Map<[u8; 56], ()>,
}

#[inline(never)]
fn ser_field_multi_sig_tracker(
    se: &mut SerState<'_>,
    val: &MultiSigTracker,
) -> Result<(), RmpSerdeErr> {
    if se.named {
        write_str(se, "multi_sig_tracker")?;
    }
    let mut st = Compound::begin(se, 1)?;
    st.field_l1map_cmp0("user_to_multi_sig_signers", &val.user_to_multi_sig_signers)?;
    Ok(())
}

// =========================================================================
// Family 7 (1,111 B): Msc12 (0x3d2f090)
// =========================================================================
#[repr(C)]
pub struct OptF64 {
    pub tag: u32,
    pub val: f64,
}

#[repr(C)]
pub struct Msc12 {
    pub sgd: OptF64,
    pub mou: [u8; 0x50],
    pub uta: L1Map<[u8; 40], ()>,
    pub f80: [u8; 0x20],
    pub fa0: [u8; 0x10],
    pub sog: [u8; 0x10],
    pub uc0: u64,
    pub uc8: u64,
    pub fd0: [u8; 0x18],
    pub fe8: [u8; 0x0c],
    pub tde: bool,
    pub tce: bool,
    pub _pad: [u8; 2],
}

#[inline(never)]
fn ser_field_msc12(se: &mut SerState<'_>, val: &Msc12) -> Result<(), RmpSerdeErr> {
    if se.named {
        write_str(se, "msc")?;
    }
    let mut st = Compound::begin(se, 12)?;
    st.field_l1map_cmp0("uta", &val.uta)?;
    st.field_ref_ser("mou", &val.mou)?;
    st.field_opt_f64_cmp0("sgd", &val.sgd)?;
    st.field_ref_ser("sog", &val.sog)?;
    st.field_bool_hoist("tde", &val.tde)?;
    ser_key_bool(st.se, "tce", val.tce)?;
    ser_ser_ref(st.se, &val.fa0)?;
    ser_key_u64(st.se, "mtpt", val.uc8)?;
    ser_key_ref(st.se, "pmc", &val.fe8)?;
    ser_key_ref(st.se, "sre", &val.fd0)?;
    ser_ser_ref(st.se, &val.f80)?;
    ser_ser_u64_spec(st.se, val.uc0)?;
    Ok(())
}

pub fn keep_all(
    se: &mut SerState<'_>,
    r: &RiskFreeRate,
    s: &Soh,
    a: &ActionDelayer,
    o: &Outr,
    c: &Ctr,
    mst: &MultiSigTracker,
    m12: &Msc12,
) -> Result<(), RmpSerdeErr> {
    ser_field_validator_l1_stream_tracker(se, r)?;
    ser_field_soh(se, s)?;
    ser_field_outr(se, o)?;
    ser_field_action_delayer(se, a)?;
    ser_field_ctr(se, c)?;
    ser_field_multi_sig_tracker(se, mst)?;
    ser_field_msc12(se, m12)?;
    ser_key_f64(se, "dummy_f64", black_box(1.0))?;
    ser_key_bool(se, "dummy_bool", black_box(true))?;
    ser_key_ref(se, "dummy_ref", &o.r1b8)?;
    ser_key_ref(se, "dummy_ref12", &m12.fe8)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layouts_match_node115_offsets() {
        assert_eq!(offset_of!(SerState<'_>, named), 0x0b);
        assert_eq!(offset_of!(Soh, sots), 0x00);
        assert_eq!(offset_of!(Soh, sotq), 0x48);
        assert_eq!(offset_of!(Soh, sqts), 0x90);
        assert_eq!(offset_of!(Soh, sqp), 0xd8);
        assert_eq!(offset_of!(Soh, sqpq), 0xf8);
        assert_eq!(offset_of!(Outr, nou), 0x160);
        assert_eq!(offset_of!(Outr, nqu), 0x168);
        assert_eq!(offset_of!(Outr, fs), 0x170);
        assert_eq!(offset_of!(Outr, ndo), 0x178);
        assert_eq!(offset_of!(Outr, r1b8), 0x1b8);
        assert_eq!(offset_of!(Outr, l), 0x1d0);
        assert_eq!(offset_of!(ActionDelayer, delayed_actions), 0x00);
        assert_eq!(offset_of!(ActionDelayer, user_to_n_delayed_actions), 0x20);
        assert_eq!(offset_of!(ActionDelayer, ldb), 0x40);
        assert_eq!(offset_of!(ActionDelayer, n_total_delayed_actions), 0x60);
        assert_eq!(offset_of!(ActionDelayer, max_n_delayed_actions), 0x68);
        assert_eq!(offset_of!(ActionDelayer, delay_scale), 0x70);
        assert_eq!(offset_of!(Ctr, tn), 0xc8);
        assert_eq!(offset_of!(Ctr, ad), 0xf8);
        assert_eq!(size_of::<Ctr>(), 0x100);
        assert_eq!(offset_of!(Msc12, mou), 0x10);
        assert_eq!(offset_of!(Msc12, uta), 0x60);
        assert_eq!(offset_of!(Msc12, tde), 0xf4);
        assert_eq!(offset_of!(Msc12, tce), 0xf5);
    }

    #[test]
    fn serializers_execute_cleanly() {
        let mut buf = Vec::new();
        let mut se = SerState { buf: &mut buf, pad: [0; 3], named: true };
        let r = RiskFreeRate([1]);
        let s = Soh { sots: [0; 9], sotq: [0; 9], sqts: [0; 9], sqp: [0; 4], sqpq: [0; 4] };
        let a = ActionDelayer {
            delayed_actions: L1Map::Small(VecDeque::new()),
            user_to_n_delayed_actions: L1Map::Small(VecDeque::new()),
            ldb: L1Map::Large(BTreeMap::new()),
            n_total_delayed_actions: 0,
            max_n_delayed_actions: 10,
            delay_scale: 1.0,
        };
        let o = Outr {
            f00: [0; 0x48], f48: [0; 0x48], f90: [0; 0x48], fd8: [0; 0x48],
            f120: [0; 0x20], f140: [0; 0x20], nou: Cell::new(1), nqu: Cell::new(2),
            fs: 0.5, ndo: 3, u180: 4, u188: 5, u190: 6, u198: 7, u1a0: 8, u1a8: 9, u1b0: 10,
            r1b8: [0; 0x18], l: true, b1d1: false, b1d2: true, _pad: [0; 5],
        };
        let c = Ctr { ac: [0; 0xc8], tn: 1, vn: 0, tc: 2, sc: 0, to: 3, so: 0, ad: 4 };
        let mst = MultiSigTracker { user_to_multi_sig_signers: L1Map::Small(VecDeque::new()) };
        let m12 = Msc12 {
            sgd: OptF64 { tag: 1, val: 2.5 }, mou: [0; 0x50], uta: L1Map::Small(VecDeque::new()),
            f80: [0; 0x20], fa0: [0; 0x10], sog: [0; 0x10], uc0: 1, uc8: 2,
            fd0: [0; 0x18], fe8: [0; 0x0c], tde: true, tce: false, _pad: [0; 2],
        };
        assert!(keep_all(&mut se, &r, &s, &a, &o, &c, &mst, &m12).is_ok());
    }
}
