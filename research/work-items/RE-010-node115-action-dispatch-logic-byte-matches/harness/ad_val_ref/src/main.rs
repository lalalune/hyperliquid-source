#![forbid(unsafe_code)]

mod other;

use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

#[derive(Clone, Copy, Default)]
pub struct SipState {
    pub k0: u64,
    pub k1: u64,
}

pub struct SipH {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
}

#[inline(never)]
fn sip_fin(mut v0: u64, mut v1: u64, v2: u64, v3: u64) -> (u64, u64) {
    v0 = v0.wrapping_add(v2).rotate_left(13) ^ v3;
    v1 = v1.wrapping_add(v3).rotate_left(17) ^ v0;
    (v0, v1)
}

impl Hasher for SipH {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= 20 {
            let a = u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            let b = u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]);
            let c = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as u64;
            self.v0 ^= a;
            self.v1 ^= b;
            self.v2 ^= c;
        }
    }

    #[inline(always)]
    fn finish(&self) -> u64 {
        let (v0, v1, v2, v3) = (self.v0, self.v1, self.v2, self.v3);
        let (v0, v1) = sip_fin(v0 ^ 0u64, v1, v2, v3);
        let (v0, v1) = sip_fin(v0 ^ 1u64, v1, v2, v3);
        let (v0, v1) = sip_fin(v0 ^ 2u64, v1, v2, v3);
        let (v0, v1) = sip_fin(v0 ^ 3u64, v1, v2, v3);
        let (v0, v1) = sip_fin(v0 ^ 4u64, v1, v2, v3);
        let (v0, v1) = sip_fin(v0 ^ 5u64, v1, v2, v3);
        let (v0, v1) = sip_fin(v0 ^ 6u64, v1, v2, v3);
        let (v0, v1) = sip_fin(v0 ^ 7u64, v1, v2, v3);
        v0 ^ v1 ^ v2 ^ v3
    }
}

impl BuildHasher for SipState {
    type Hasher = SipH;

    #[inline(always)]
    fn build_hasher(&self) -> SipH {
        SipH {
            v0: self.k0 ^ 0x736f6d6570736575,
            v1: self.k1 ^ 0x646f72616e646f6d,
            v2: self.k0 ^ 0x6c7967656e657261,
            v3: self.k1 ^ 0x7465646279746573,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

impl AsRef<[u8; 20]> for User {
    #[inline(always)]
    fn as_ref(&self) -> &[u8; 20] {
        &self.0
    }
}

impl PartialEq for User {
    fn eq(&self, other: &Self) -> bool {
        eq_lib::UserKeyEq::outer_eq(self, other)
    }
}

impl std::hash::Hash for User {
    #[inline(always)]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

#[repr(C)]
pub struct Exchange {
    pub _pad0: [u8; 0xb78],
    pub prior_keys: BTreeSet<User>,
    pub _pad1: [u8; 0x3ca0 - 0xb78 - 24],
    pub alias_table: IndexMap<User, User, SipState>,
}

pub type AuxMap = BTreeMap<(u64, u64), u8>;

#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    PriorKey = 0x120,
    Other([u128; 6]) = 417,
}

#[repr(u8)]
pub enum ActionResultWrap {
    A0 = 0,
    A1 = 1,
    A2 = 2,
    A3 = 3,
    A4 = 4,
    A5 = 5,
    A6 = 6,
    A7 = 7,
    A8 = 8,
    A9 = 9,
    A10 = 10,
    A11 = 11,
    A12 = 12,
    A13 = 13,
    Ok([u128; 7]) = 14,
    Err(ActionError) = 15,
}

pub struct Act(pub [u64; 4]);

#[inline(never)]
fn alias_override(ex: &Exchange, user: &User) -> Option<User> {
    if black_box(false) {
        panic!("ov");
    }
    black_box((ex as *const _ as usize, user as *const _ as usize));
    black_box(None)
}

#[inline(never)]
fn check1(ex: &Exchange, eff: &User, aux: &AuxMap) -> Result<(), ActionError> {
    if black_box(false) {
        panic!("c1");
    }
    black_box((
        ex as *const _ as usize,
        eff as *const _ as usize,
        aux as *const _ as usize,
    ));
    black_box(Ok(()))
}

#[inline(never)]
fn check2(ex: &Exchange, mut eff: User, aux: AuxMap, flag: u8) -> Result<(), ActionError> {
    if black_box(false) {
        panic!("c2");
    }
    black_box(&mut eff);
    black_box((ex as *const _ as usize, flag));
    for kv in aux {
        black_box(kv);
    }
    black_box(Ok(()))
}

#[inline(never)]
fn sink_val(act: &Act, mut user: User, ex: &mut Exchange) -> ActionResultWrap {
    if black_box(false) {
        panic!("sv");
    }
    black_box(&mut user);
    black_box((act as *const _ as usize, ex as *mut _ as usize));
    black_box(ActionResultWrap::Ok([0; 7]))
}

#[inline(never)]
fn sink_ref(act: &Act, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    if black_box(false) {
        panic!("sr");
    }
    black_box((
        act as *const _ as usize,
        user as *const _ as usize,
        ex as *mut _ as usize,
    ));
    black_box(ActionResultWrap::Ok([0; 7]))
}

#[inline(never)]
fn use_into_iter_other(m: AuxMap) {
    for kv in m {
        black_box(kv);
    }
}

#[inline(never)]
pub fn e2b_1087(ex: &mut Exchange, user: &User, act: &Act) -> ActionResultWrap {
    let mut effective;
    if let Some(ov) = alias_override(ex, user) {
        effective = ov;
    } else {
        effective = *user;
        let k = *user;
        if let Some(&a) = ex.alias_table.get(&k) {
            effective = a;
        }
    }
    if ex.prior_keys.contains(user) || ex.prior_keys.contains(&effective) {
        return ActionResultWrap::Err(ActionError::PriorKey);
    }
    let aux = AuxMap::new();
    if let Err(e) = check1(ex, &effective, &aux) {
        return ActionResultWrap::Err(e);
    }
    if let Err(e) = check2(ex, effective, aux, 0) {
        return ActionResultWrap::Err(e);
    }
    sink_val(act, *user, ex)
}

#[inline(never)]
pub fn e2b_1061(ex: &mut Exchange, user: &User, act: &Act) -> ActionResultWrap {
    let mut effective;
    if let Some(ov) = alias_override(ex, user) {
        effective = ov;
    } else {
        effective = *user;
        let k = *user;
        if let Some(&a) = ex.alias_table.get(&k) {
            effective = a;
        }
    }
    if ex.prior_keys.contains(user) || ex.prior_keys.contains(&effective) {
        return ActionResultWrap::Err(ActionError::PriorKey);
    }
    let aux = AuxMap::new();
    if let Err(e) = check1(ex, &effective, &aux) {
        return ActionResultWrap::Err(e);
    }
    if let Err(e) = check2(ex, effective, aux, 0) {
        return ActionResultWrap::Err(e);
    }
    sink_ref(act, user, ex)
}

fn main() {
    let mut ex = Exchange {
        _pad0: [0; 0xb78],
        prior_keys: BTreeSet::new(),
        _pad1: [0; 0x3ca0 - 0xb78 - 24],
        alias_table: IndexMap::with_hasher(SipState::default()),
    };
    let u = User([1; 20]);
    let act = Act([7; 4]);
    let mut m = AuxMap::new();
    m.insert((1, 2), 3);
    use_into_iter_other(m);
    other::touch_other(&mut ex.alias_table, u);
    let _ = black_box(check2(&ex, u, AuxMap::new(), black_box(1)));
    black_box(e2b_1087(&mut ex, &u, &act));
    black_box(e2b_1061(&mut ex, &u, &act));
}
