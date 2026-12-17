//! Node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
//! first-party `vaults` (`#3925`) `rmp_serde` serializers (Wave 1).
//!
//! Covers 11 strictly disjoint, previously uncovered first-party `vaults` FDEs
//! (5,810 bytes across 4 families / 7 compiled shapes) at 0 non-relocation byte diffs:
//! - `Vault::user_states` (`3 x 289 B`): `0x293e850`, `0x44f6ac0`, `0x4e0de30`
//! - `ChildVaults` (`3 x 426 B`): `0x27690d0`, `0x46d80d0`, `0x53cde80`
//! - `VaultUserState` (`643 B`, `679 B`, `707 B`): `0x28baef0`, `0x4d7f3b0`, `0x44a7470`
//! - `Vault` (`828 B`, `808 B`): `0x4d7ee30`, `0x28b9e30`

#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
use std::io;

#[repr(C)]
pub struct SerState<'a> {
    pub buf: &'a mut Vec<u8>,
    pub pad: [u8; 3],
    pub named: bool,
}

#[derive(Debug)]
pub enum ValueWriteError {
    InvalidMarkerWrite(io::Error),
    InvalidDataWrite(io::Error),
}

#[derive(Debug)]
pub enum RmpSerdeErr {
    InvalidValueWrite(ValueWriteError),
    UnknownLength,
    DepthLimitExceeded,
    ExtraUnit,
    Syntax(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    #[inline(always)]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        match self {
            Self::Small(d) => L1MapIter::Small(d.iter()),
            Self::Large(m) => L1MapIter::Large(m.iter()),
        }
    }
    #[inline(always)]
    pub fn iter_wrap(&self) -> IterWrap<'_, K, V> {
        IterWrap(self.iter())
    }
}

#[derive(Copy, Clone)]
#[repr(C)]
pub struct BoolArg(pub bool);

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
fn write_f64_vw(ser: &mut SerState<'_>, v: f64) -> Result<(), ValueWriteError> {
    black_box((ser, v, 4u8));
    black_box(Ok(()))
}
#[inline(never)]
fn write_uint(ser: &mut SerState<'_>, v: u64) -> Result<Marker, ValueWriteError> {
    black_box((ser, v, 5u8));
    black_box(Ok(Marker::U64))
}
#[inline(never)]
fn write_sint(ser: &mut SerState<'_>, v: i64) -> Result<Marker, ValueWriteError> {
    black_box((ser, v, 6u8));
    black_box(Ok(Marker::U64))
}
#[inline(never)]
fn ser_f64_rmp(ser: &mut SerState<'_>, v: f64) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 7u8));
    black_box(Ok(()))
}
#[inline(never)]
fn ser_key_f64(ser: &mut SerState<'_>, key: &str, v: f64) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 8u8));
    black_box(Ok(()))
}
#[inline(never)]
fn ser_ser_f64_a(ser: &mut SerState<'_>, v: f64) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 9u8));
    black_box(Ok(()))
}
#[inline(never)]
fn ser_ser_f64_b(ser: &mut SerState<'_>, v: f64) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 10u8));
    black_box(Ok(()))
}
#[inline(never)]
fn ser_key_bool(ser: &mut SerState<'_>, key: &str, v: BoolArg) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 11u8));
    black_box(Ok(()))
}
#[inline(never)]
fn ser_ser_bool(ser: &mut SerState<'_>, v: bool) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 12u8));
    black_box(Ok(()))
}
#[inline(never)]
fn ser_ref_ser<T>(field: &T, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    black_box((field, ser, 13u8));
    black_box(Ok(()))
}
#[inline(never)]
fn ser_ser_ref<T>(ser: &mut SerState<'_>, field: &T) -> Result<(), RmpSerdeErr> {
    black_box((ser, field, 14u8));
    black_box(Ok(()))
}
#[inline(never)]
fn ser_ser_ref_b<T>(ser: &mut SerState<'_>, field: &T) -> Result<(), RmpSerdeErr> {
    black_box((ser, field, 15u8));
    black_box(Ok(()))
}
#[inline(never)]
fn ser_key_ref<T>(ser: &mut SerState<'_>, key: &str, field: &T) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, field, 16u8));
    black_box(Ok(()))
}
#[inline(never)]
fn ser_triple_ref<T>(ser: &mut SerState<'_>, field: &&&T) -> Result<(), RmpSerdeErr> {
    black_box((ser, field, 17u8));
    black_box(Ok(()))
}
#[inline(never)]
fn collect_map_iter<K, V>(
    ser: &mut SerState<'_>,
    it: IterWrap<'_, K, V>,
) -> Result<(), RmpSerdeErr> {
    black_box((ser, it, 18u8));
    black_box(Ok(()))
}

struct Compound<'a, 'b> {
    se: &'a mut SerState<'b>,
}
impl<'a, 'b> Compound<'a, 'b> {
    #[inline(always)]
    fn begin(se: &'a mut SerState<'b>, len: u32) -> Result<Self, RmpSerdeErr> {
        if se.named {
            write_map_len(se, len)?;
        } else {
            write_array_len(se, len)?;
        }
        Ok(Self { se })
    }
    #[inline(always)]
    fn ser_key(&mut self, key: &str) -> Result<(), RmpSerdeErr> {
        if self.se.named {
            write_str(self.se, key)?;
        }
        Ok(())
    }
    #[inline(always)]
    fn ser_key_vw(&mut self, key: &str) -> Result<(), ValueWriteError> {
        if self.se.named {
            write_str(self.se, key)?;
        }
        Ok(())
    }
    #[inline(always)]
    fn field_ser_ref<T>(&mut self, key: &str, v: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ser_ref(self.se, v)
    }
    #[inline(always)]
    fn field_key_ref<T>(&mut self, key: &str, name: &str, v: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_key_ref(self.se, name, v)
    }
    #[inline(always)]
    fn field_ref_ser<T>(&mut self, key: &str, v: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ref_ser(v, self.se)
    }
    #[inline(always)]
    fn field_triple_ref<T>(&mut self, key: &str, v: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        let r = v;
        let rr = &r;
        ser_triple_ref(self.se, &rr)
    }
}

macro_rules! try_vw {
    ($e:expr, $lbl:lifetime) => {
        match $e {
            Ok(_) => {}
            Err(e) => break $lbl Err(RmpSerdeErr::InvalidValueWrite(e)),
        }
    };
}

// ===========================================================================
// 1. Vault::user_states field helper (3 x 289 B: 0x293e850, 0x44f6ac0, 0x4e0de30)
// ===========================================================================
#[inline(never)]
fn ser_vault_user_states_289(
    ser: &mut SerState<'_>,
    m: &L1Map<[u8; 72], ()>,
) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str(ser, "user_states")?;
    }
    collect_map_iter(ser, m.iter_wrap())
}

// ===========================================================================
// 2. ChildVaults tagged struct variant (3 x 426 B: 0x27690d0, 0x46d80d0, 0x53cde80)
// ===========================================================================
#[repr(C)]
pub struct TagCtx<'a, 'b> {
    pub pad: [u8; 0x20],
    pub tag_key: &'static str,
    pub tag_val: &'static str,
    pub se: &'a mut SerState<'b>,
}

#[repr(C)]
pub struct ChildVaults {
    pub child_vault_addresses: [u8; 0x18],
    pub assets: [u8; 0x18],
}

#[inline(never)]
pub fn ser_child_vaults_426(
    val: &ChildVaults,
    ctx: &mut TagCtx<'_, '_>,
) -> Result<(), RmpSerdeErr> {
    let mut st = 'vw: {
        let mut st = match Compound::begin(ctx.se, 3) {
            Ok(s) => s,
            Err(e) => break 'vw Err(e),
        };
        let tag_val = ctx.tag_val;
        try_vw!(st.ser_key_vw(ctx.tag_key), 'vw);
        try_vw!(write_str(st.se, tag_val), 'vw);
        Ok(st)
    }?;
    st.field_ser_ref("childVaultAddresses", &val.child_vault_addresses)?;
    st.field_key_ref("assets", "UnvalidatedCollection", &val.assets)?;
    Ok(())
}

// ===========================================================================
// 3. VaultUserState (643 B 0x28baef0, 679 B 0x4d7f3b0, 707 B 0x44a7470)
// ===========================================================================
#[repr(C)]
pub struct VaultUserState {
    pub f: f64,
    pub b: u64,
    pub n: i64,
    pub v: [u8; 12],
    pub l: [u8; 12],
}

#[inline(never)]
pub fn ser_vault_user_state_643(
    s: &VaultUserState,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 4)?;
    'vw: {
        if st.se.named {
            try_vw!(write_str(st.se, "o"), 'vw);
        }
        let mut inner = match Compound::begin(st.se, 2) {
            Ok(x) => x,
            Err(e) => break 'vw Err(e),
        };
        let f_val = s.f;
        try_vw!(inner.ser_key_vw("f"), 'vw);
        try_vw!(write_f64_vw(inner.se, f_val), 'vw);
        try_vw!(inner.ser_key_vw("b"), 'vw);
        try_vw!(write_uint(inner.se, s.b), 'vw);
        try_vw!(st.ser_key_vw("n"), 'vw);
        try_vw!(write_sint(st.se, s.n), 'vw);
        Ok(())
    }?;
    st.field_key_ref("v", "Time", &s.v)?;
    st.field_key_ref("l", "Time", &s.l)?;
    Ok(())
}

#[inline(never)]
pub fn ser_vault_user_state_679(
    s: &VaultUserState,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 4)?;
    'vw: {
        if st.se.named {
            try_vw!(write_str(st.se, "o"), 'vw);
        }
        let mut inner = match Compound::begin(st.se, 2) {
            Ok(x) => x,
            Err(e) => break 'vw Err(e),
        };
        let f_val = s.f;
        try_vw!(inner.ser_key_vw("f"), 'vw);
        try_vw!(write_f64_vw(inner.se, f_val), 'vw);
        try_vw!(inner.ser_key_vw("b"), 'vw);
        try_vw!(write_uint(inner.se, s.b), 'vw);
        try_vw!(st.ser_key_vw("n"), 'vw);
        try_vw!(write_sint(st.se, s.n), 'vw);
        Ok(())
    }?;
    st.field_triple_ref("v", &s.v)?;
    st.field_triple_ref("l", &s.l)?;
    Ok(())
}

#[inline(always)]
fn ser_ownership_707(s: &VaultUserState, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut inner = Compound::begin(ser, 2)?;
    let f_val = s.f;
    inner.ser_key_vw("f")?;
    ser_f64_rmp(inner.se, f_val)?;
    inner.ser_key_vw("b")?;
    write_uint(inner.se, s.b)?;
    Ok(())
}

#[inline(never)]
pub fn ser_vault_user_state_707(
    s: &VaultUserState,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 4)?;
    'vw: {
        if st.se.named {
            try_vw!(write_str(st.se, "o"), 'vw);
        }
        if let Err(e) = ser_ownership_707(s, st.se) {
            break 'vw Err(e);
        }
        if let Err(e) = (|| -> Result<(), RmpSerdeErr> {
            st.ser_key_vw("n")?;
            write_sint(st.se, s.n)?;
            Ok(())
        })() {
            break 'vw Err(e);
        }
        Ok(())
    }?;
    st.field_triple_ref("v", &s.v)?;
    st.field_triple_ref("l", &s.l)?;
    Ok(())
}

// ===========================================================================
// 4. Vault (828 B 0x4d7ee30, 808 B 0x28b9e30)
// ===========================================================================
#[repr(C)]
pub struct Vault {
    pub relationship: [u8; 32],
    pub name: String,
    pub description: String,
    pub user_states: [u8; 32],
    pub leader_commission: f64,
    pub max_distributable: f64,
    pub create_time: [u8; 12],
    pub vault_user: [u8; 20],
    pub leader: [u8; 20],
    pub is_closed: bool,
    pub allow_deposits: bool,
    pub always_close_on_withdraw: bool,
    pub b7: bool,
}

#[inline(never)]
pub fn ser_vault_828(v: &Vault, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 13)?;
    'vw: {
        let name: &str = &v.name;
        try_vw!(st.ser_key_vw("name"), 'vw);
        try_vw!(write_str(st.se, name), 'vw);
        let desc: &str = &v.description;
        try_vw!(st.ser_key_vw("description"), 'vw);
        try_vw!(write_str(st.se, desc), 'vw);
        Ok(())
    }?;
    st.field_triple_ref("create_time", &v.create_time)?;
    st.field_ref_ser("vault_user", &v.vault_user)?;
    st.field_ref_ser("leader", &v.leader)?;
    ser_ser_ref(st.se, &v.user_states)?;
    ser_key_f64(st.se, "leader_commission", v.leader_commission)?;
    ser_key_bool(st.se, "is_closed", BoolArg(v.is_closed))?;
    ser_ser_f64_b(st.se, v.max_distributable)?;
    ser_key_bool(st.se, "allow_deposits", BoolArg(v.allow_deposits))?;
    ser_ser_ref_b(st.se, &v.relationship)?;
    ser_key_bool(
        st.se,
        "always_close_on_withdraw",
        BoolArg(v.always_close_on_withdraw),
    )?;
    ser_ser_bool(st.se, v.b7)?;
    Ok(())
}

#[inline(never)]
pub fn ser_vault_808(v: &Vault, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 13)?;
    'vw: {
        let name: &str = &v.name;
        try_vw!(st.ser_key_vw("name"), 'vw);
        try_vw!(write_str(st.se, name), 'vw);
        let desc: &str = &v.description;
        try_vw!(st.ser_key_vw("description"), 'vw);
        try_vw!(write_str(st.se, desc), 'vw);
        Ok(())
    }?;
    st.field_key_ref("create_time", "Time", &v.create_time)?;
    st.field_ref_ser("vault_user", &v.vault_user)?;
    st.field_ref_ser("leader", &v.leader)?;
    ser_ser_ref(st.se, &v.user_states)?;
    ser_ser_f64_a(st.se, v.leader_commission)?;
    ser_key_bool(st.se, "is_closed", BoolArg(v.is_closed))?;
    ser_ser_f64_b(st.se, v.max_distributable)?;
    ser_key_bool(st.se, "allow_deposits", BoolArg(v.allow_deposits))?;
    ser_ser_ref_b(st.se, &v.relationship)?;
    ser_key_bool(
        st.se,
        "always_close_on_withdraw",
        BoolArg(v.always_close_on_withdraw),
    )?;
    ser_ser_bool(st.se, v.b7)?;
    Ok(())
}

pub fn _keep_stubs(
    ser: &mut SerState<'_>,
    k: &str,
    m: &L1Map<[u8; 72], ()>,
    cv: &ChildVaults,
    ctx: &mut TagCtx<'_, '_>,
    us: &VaultUserState,
    v: &Vault,
) -> Result<(), RmpSerdeErr> {
    let _ = write_map_len(ser, 0);
    let _ = write_array_len(ser, 0);
    let _ = write_str(ser, k);
    let _ = write_f64_vw(ser, 0.0);
    let _ = write_uint(ser, 0);
    let _ = write_sint(ser, 0);
    let _ = ser_key_ref(ser, k, &cv.assets);
    let _ = ser_key_ref(ser, k, &us.v);
    let _ = ser_key_f64(ser, k, 0.0);
    let _ = ser_key_bool(ser, k, BoolArg(false));
    ser_vault_user_states_289(ser, m)?;
    ser_child_vaults_426(cv, ctx)?;
    ser_vault_user_state_643(us, ser)?;
    ser_vault_user_state_679(us, ser)?;
    ser_vault_user_state_707(us, ser)?;
    ser_vault_828(v, ser)?;
    ser_vault_808(v, ser)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout_offsets_match_node115_binary() {
        assert_eq!(offset_of!(SerState<'_>, named), 0x0b);
        assert_eq!(offset_of!(TagCtx<'_, '_>, tag_key), 0x20);
        assert_eq!(offset_of!(TagCtx<'_, '_>, tag_val), 0x30);
        assert_eq!(offset_of!(TagCtx<'_, '_>, se), 0x40);
        assert_eq!(offset_of!(ChildVaults, child_vault_addresses), 0x00);
        assert_eq!(offset_of!(ChildVaults, assets), 0x18);
        assert_eq!(offset_of!(VaultUserState, f), 0x00);
        assert_eq!(offset_of!(VaultUserState, b), 0x08);
        assert_eq!(offset_of!(VaultUserState, n), 0x10);
        assert_eq!(offset_of!(VaultUserState, v), 0x18);
        assert_eq!(offset_of!(VaultUserState, l), 0x24);
        assert_eq!(offset_of!(Vault, relationship), 0x00);
        assert_eq!(offset_of!(Vault, name), 0x20);
        assert_eq!(offset_of!(Vault, description), 0x38);
        assert_eq!(offset_of!(Vault, user_states), 0x50);
        assert_eq!(offset_of!(Vault, leader_commission), 0x70);
        assert_eq!(offset_of!(Vault, max_distributable), 0x78);
        assert_eq!(offset_of!(Vault, create_time), 0x80);
        assert_eq!(offset_of!(Vault, vault_user), 0x8c);
        assert_eq!(offset_of!(Vault, leader), 0xa0);
        assert_eq!(offset_of!(Vault, is_closed), 0xb4);
        assert_eq!(offset_of!(Vault, allow_deposits), 0xb5);
        assert_eq!(offset_of!(Vault, always_close_on_withdraw), 0xb6);
        assert_eq!(offset_of!(Vault, b7), 0xb7);
        assert_eq!(size_of::<BoolArg>(), 1);
    }

    #[test]
    fn serializers_execute_named_and_unnamed_cleanly() {
        for named in [false, true] {
            let mut buf = Vec::new();
            let mut ser = SerState {
                buf: &mut buf,
                pad: [0; 3],
                named,
            };
            let m: L1Map<[u8; 72], ()> = L1Map::Small(VecDeque::new());
            assert!(ser_vault_user_states_289(&mut ser, &m).is_ok());

            let us = VaultUserState {
                f: 0.25,
                b: 1000,
                n: -50,
                v: [1; 12],
                l: [2; 12],
            };
            assert!(ser_vault_user_state_643(&us, &mut ser).is_ok());
            assert!(ser_vault_user_state_679(&us, &mut ser).is_ok());
            assert!(ser_vault_user_state_707(&us, &mut ser).is_ok());

            let v = Vault {
                relationship: [0; 32],
                name: String::from("hlp"),
                description: String::from("vault"),
                user_states: [0; 32],
                leader_commission: 0.1,
                max_distributable: 100.0,
                create_time: [3; 12],
                vault_user: [4; 20],
                leader: [5; 20],
                is_closed: false,
                allow_deposits: true,
                always_close_on_withdraw: false,
                b7: true,
            };
            assert!(ser_vault_828(&v, &mut ser).is_ok());
            assert!(ser_vault_808(&v, &mut ser).is_ok());

            let cv = ChildVaults {
                child_vault_addresses: [6; 24],
                assets: [7; 24],
            };
            let mut ctx = TagCtx {
                pad: [0; 0x20],
                tag_key: "type",
                tag_val: "child",
                se: &mut ser,
            };
            assert!(ser_child_vaults_426(&cv, &mut ctx).is_ok());
        }
    }
}
