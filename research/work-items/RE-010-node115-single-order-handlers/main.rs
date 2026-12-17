//! RE-010 single modify and TWAP cancel wrapper calling conventions.
#![forbid(unsafe_code)]

mod other;

use indexmap::IndexMap;
use std::collections::BTreeSet;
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

#[derive(Clone, Copy)]
/// Only the single 20-byte write used by User::hash is in scope here.
pub struct SipH {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    tail: u64,
}

#[inline(never)]
fn mixing_pair(a: u64, b: u64, r: u32) -> (u64, u64) {
    let sum = a.wrapping_add(b);
    (sum, b.rotate_left(r) ^ sum)
}
impl SipH {
    #[inline(always)]
    fn round(&mut self) {
        (self.v0, self.v1) = mixing_pair(self.v0, self.v1, 13);
        (self.v2, self.v3) = mixing_pair(self.v2, self.v3, 16);
        (self.v0, self.v3) = mixing_pair(self.v0.rotate_left(32), self.v3, 21);
        (self.v2, self.v1) = mixing_pair(self.v2, self.v1, 17);
        self.v2 = self.v2.rotate_left(32)
    }
    #[inline(always)]
    fn block(&mut self, word: u64) {
        self.v3 ^= word;
        self.round();
        self.v0 ^= word;
    }
}
impl Hasher for SipH {
    #[inline(always)]
    fn write(&mut self, b: &[u8]) {
        assert_eq!(b.len(), 20);
        self.block(u64::from_le_bytes(b[0..8].try_into().unwrap()));
        self.block(u64::from_le_bytes(b[8..16].try_into().unwrap()));
        self.tail = u64::from(u32::from_le_bytes(b[16..20].try_into().unwrap())) | 20u64 << 56;
    }
    #[inline(always)]
    fn finish(&self) -> u64 {
        let mut h = *self;
        h.block(h.tail);
        h.v2 ^= 255;
        h.round();
        h.round();
        h.round();
        h.v0 ^ h.v1 ^ h.v2 ^ h.v3
    }
}

impl BuildHasher for SipState {
    type Hasher = SipH;

    #[inline(always)]
    fn build_hasher(&self) -> SipH {
        SipH {
            tail: 0,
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
    pub _a: [u8; 0x90],
    pub spot: [u8; 16],
    pub _b: [u8; 0x7c0 - 0xa0],
    pub dexes: [u8; 16],
    pub _c: [u8; 0xb78 - 0x7d0],
    pub prior_keys: BTreeSet<User>,
    pub _pad1: [u8; 0x3ca0 - 0xb78 - 24],
    pub alias_table: IndexMap<User, User, SipState>,
}

// A 24-byte ordered set, consumed by the second check.
type AuxMap = BTreeSet<Key>;

use resolver::{market, ActionError, Market};
// Retain the 15 success tags and 16-byte alignment for the Result niche.
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1,
    A2 = 2,
    A3 = 3,
    A4 = 4,
    Cancel(Result<(), ActionError>) = 5,
    A6 = 6,
    A7 = 7,
    A8 = 8,
    A9 = 9,
    A10 = 10,
    A11 = 11,
    A12 = 12,
    A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;

pub struct Act(pub [u32; 58]);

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
fn use_into_iter_other(m: AuxMap) {
    for kv in m {
        black_box(kv);
    }
}

// Admission keys projected from the code that precedes 0x243d590.
// Keep all variants so Dex and Outcome have the observed layouts.
#[allow(dead_code)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
enum Key {
    Dex(usize),
    Market(Market),
    Token(usize),
    Outcome,
    Explicit(bool),
}

type Selection = Result<AuxMap, ActionError>;

#[allow(dead_code)]
struct Scalar<'a> {
    iter: std::array::IntoIter<u32, 1>,
    ctx: &'a Exchange,
}
#[inline(never)]
fn choose_scalar(mut request: Scalar) -> Selection {
    black_box(&mut request);
    black_box(Ok(Default::default()))
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Order {
    fields: [u64; 4],
    asset: u32,
    more: [u8; 18],
    reduce: bool,
    end: u8,
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Modify {
    key: [u64; 3],
    order: Order,
    mode: bool,
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Twap {
    id: u64,
    asset: u32,
}
// The central call passes addresses inside the payload. The returned 48-byte value is opaque.
#[inline(never)]
fn modify(
    ex: &mut Exchange,
    mut user: User,
    key: &[u64; 3],
    order: &Order,
    mode: bool,
) -> Result<[u64; 6], ActionError> {
    black_box((ex, &mut user, key, order, mode));
    black_box(Ok([0; 6]))
}
#[inline(never)]
fn cancel(ex: &mut Exchange, user: &User, market: Market, id: u64) -> Result<(), ActionError> {
    black_box((ex, user, market, id));
    black_box(Ok(()))
}

#[inline(never)]
pub fn route_12(ex: &mut Exchange, user: &User, a: &Modify) -> ActionResultWrap {
    let mut effective;
    if let Some(override_key) = alias_override(ex, user) {
        effective = override_key;
    } else {
        effective = *user;
        let lookup = *user;
        if let Some(&alias) = ex.alias_table.get(&lookup) {
            effective = alias;
        }
    }
    let reducing = a.order.reduce;
    if !reducing && (ex.prior_keys.contains(user) || ex.prior_keys.contains(&effective)) {
        return Err(ActionError::PriorKey);
    }
    let keys = choose_scalar(Scalar {
        iter: [a.order.asset].into_iter(),
        ctx: ex,
    })?;
    check1(ex, &effective, &keys)?;
    check2(ex, effective, keys, reducing as u8)?;

    modify(ex, *user, &a.key, &a.order, a.mode)?;
    Ok(Success::Unit)
}
#[inline(never)]
pub fn route_35(ex: &mut Exchange, user: &User, id: u64, asset: u32) -> ActionResultWrap {
    let mut effective;
    if let Some(override_key) = alias_override(ex, user) {
        effective = override_key;
    } else {
        effective = *user;
        let lookup = *user;
        if let Some(&alias) = ex.alias_table.get(&lookup) {
            effective = alias;
        }
    }
    let reducing = true;
    if !reducing && (ex.prior_keys.contains(user) || ex.prior_keys.contains(&effective)) {
        return Err(ActionError::PriorKey);
    }
    let keys = choose_scalar(Scalar {
        iter: [asset].into_iter(),
        ctx: ex,
    })?;
    check1(ex, &effective, &keys)?;
    check2(ex, effective, keys, reducing as u8)?;

    perform_35(id, asset, user, ex)
}
#[inline(always)]
fn perform_35(id: u64, asset: u32, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    let market = market(asset, &ex.dexes, &ex.spot)?;
    if id < 0x0ccc_cccc_cccc_cccc {
        Ok(Success::Cancel(cancel(ex, user, market, id)))
    } else {
        Err(ActionError::Overflow(id))
    }
}
#[inline(never)]
pub fn inner_35(a: &Twap, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    let market = market(a.asset, &ex.dexes, &ex.spot)?;
    let id = a.id;
    if id < 0x0ccc_cccc_cccc_cccc {
        Ok(Success::Cancel(cancel(ex, user, market, id)))
    } else {
        Err(ActionError::Overflow(id))
    }
}
fn main() {
    let mut ex = Exchange {
        _a: [0; 0x90],
        spot: [0; 16],
        _b: [0; 0x7c0 - 0xa0],
        dexes: [0; 16],
        _c: [0; 0xb78 - 0x7d0],
        prior_keys: BTreeSet::new(),
        _pad1: [0; 0x3ca0 - 0xb78 - 24],
        alias_table: IndexMap::with_hasher(SipState::default()),
    };
    let u = User([1; 20]);

    let mut keys = AuxMap::new();
    keys.insert(Key::Token(0));
    use_into_iter_other(keys);
    other::touch_other(&mut ex.alias_table, u);
    let _ = black_box(check2(&ex, u, AuxMap::new(), black_box(1)));

    black_box(route_12 as *const ());
    black_box(route_35 as *const ());
    black_box(inner_12 as *const ());
    black_box(inner_35 as *const ());
    black_box(apply as *const ());
    black_box(modify as *const ());
    black_box(cancel as *const ());
}

// The direct and timed wrappers pass separate local copies to the same native body.
#[inline(never)]
fn apply(
    ex: &mut Exchange,
    mut user: User,
    mut key: [u64; 3],
    mut order: Order,
    mode: bool,
) -> Result<[u64; 6], ActionError> {
    black_box((ex, &mut user, &mut key, &mut order, mode));
    black_box(Ok([0; 6]))
}
#[inline(never)]
pub fn inner_12(a: &Modify, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let mode = a.mode;
    let key = a.key;
    let order = a.order;
    apply(ex, user, key, order, mode)?;
    Ok(Success::Unit)
}
