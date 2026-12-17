//! #115 fallible admission wrappers. Only the named entry points and
//! evm_guard are compared. The opaque calls preserve the observed ABI.
//! This file adapts the MIT ad_val_ref and account-wrappers experiments.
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
    pub _pad0: [u8; 0xb78],
    pub prior_keys: BTreeSet<User>,
    pub _pad1: [u8; 0x3ca0 - 0xb78 - 24],
    pub alias_table: IndexMap<User, User, SipState>,
    _pad2: [u8; PAD],
    enabled: bool,
}

// A 24-byte ordered set, consumed by the second check.
type AuxMap = BTreeSet<Key>;

#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Disabled = 0x92,
    PriorKey = 0x120,
    Other([u128; 6]) = 417,
}

// Retain the 15 success tags and 16-byte alignment for the Result niche.
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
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

const PAD: usize = 0x42ad - 0x3ca0 - std::mem::size_of::<IndexMap<User, User, SipState>>();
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
enum Market {
    Perp(usize),
    Spot(usize),
}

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

use inner::{
    classify,
    dispatch::{OrderRow, Rows, TwapRequest},
    Multi,
};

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
#[inline(never)]
fn orders(mut request: (std::slice::Iter<OrderRow>, &Exchange)) -> Selection {
    let _ = black_box(&mut request);
    black_box(Ok(Default::default()))
}
#[inline(never)]
// Keep distinct target calls separate even for equal payload layouts.
fn choose<const ARM: usize, A>(a: &A, e: &Exchange) -> Selection {
    black_box((ARM, a, e));
    black_box(Ok(Default::default()))
}
#[inline(never)]
fn sink_val<const ARM: usize, A>(a: &A, mut u: User, e: &mut Exchange) -> ActionResultWrap {
    if black_box(false) {
        panic!("value")
    }
    black_box((ARM, a, &mut u, e));
    black_box(Ok(Success::Unit))
}
#[inline(never)]
fn sink_ref<const ARM: usize, A>(a: &A, u: &User, e: &mut Exchange) -> ActionResultWrap {
    if black_box(false) {
        panic!("ref")
    }
    black_box((ARM, a, u, e));
    black_box(Ok(Success::Unit))
}
#[inline(never)]
fn deposit(e: &mut Exchange, u: &User, amount: u64) -> Result<(), ActionError> {
    black_box((e, u, amount));
    black_box(Ok(()))
}
#[inline(never)]
fn send(e: &mut Exchange, u: &User, a: &Act) -> Result<(), ActionError> {
    black_box((e, u, a));
    black_box(Ok(()))
}
#[inline(never)]
pub fn evm_guard(a: &Act, u: User, e: &mut Exchange) -> ActionResultWrap {
    if !e.enabled {
        return Err(ActionError::Disabled);
    }
    send(e, &u, a)?;
    Ok(Success::Unit)
}

macro_rules! handler {
    ($name:ident($ex:ident,$user:ident,$act:ident:$ty:ty) $flag:expr, $select:expr, $sink:expr) => {
        #[inline(never)]
        pub fn $name($ex: &mut Exchange, $user: &User, $act: &$ty) -> ActionResultWrap {
            let mut effective;
            if let Some(override_key) = alias_override($ex, $user) {
                effective = override_key;
            } else {
                effective = *$user;
                let lookup = *$user;
                if let Some(&alias) = $ex.alias_table.get(&lookup) {
                    effective = alias;
                }
            }
            let reducing = $flag;
            if !reducing && ($ex.prior_keys.contains($user) || $ex.prior_keys.contains(&effective))
            {
                return Err(ActionError::PriorKey);
            }
            let keys = $select?;
            check1($ex, &effective, &keys)?;
            check2($ex, effective, keys, reducing as u8)?;
            $sink
        }
    };
}
macro_rules! asset {
    ($name:ident, $index:literal, $offset:literal, $sink:ident, $($copy:tt)?) => {
        handler!($name(ex, user, act: Act) false,
            choose_scalar(Scalar { iter: [act.0[$offset / 4]].into_iter(), ctx: ex }),
            $sink::<$index, _>(act, $($copy)? user, ex)
        );
    }
}
asset!(route_37, 37, 8, sink_ref,);
asset!(route_38, 38, 24, sink_val, *);
asset!(route_39, 39, 4, sink_ref,);
asset!(route_89, 89, 80, sink_val, *);

handler!(route_14(ex, user, act: Rows<OrderRow>) act.0.iter().all(|row| row.flag),
    orders((act.0.iter(), ex)), sink_val::<14, _>(act, *user, ex));
handler!(route_36(ex, user, act: TwapRequest) act.flag,
    choose_scalar(Scalar {
        iter: [u32::from_le_bytes(act.prefix[72..76].try_into().unwrap())].into_iter(),
        ctx: ex
    }),
    sink_val::<36, _>(act, *user, ex));

// The inner tag selects the checks. The dispatcher still needs the outer
// object and the address supplied by the caller.
handler!(route_52(ex, user, act: Multi) classify(&act.inner),
    choose::<52, _>(&*act.inner, ex), sink_ref::<52, _>(act, user, ex));
handler!(route_68(ex, user, act: Act) false, choose::<68, _>(act, ex), sink_val::<68, _>(act, *user, ex));
handler!(route_75(ex, user, act: Act) false, choose::<75, _>(act, ex), evm_guard(act, *user, ex));

// A direct conversion of the deposit reply retains the separate error
// copy in the final block. A further ? merged it with the previous check.
handler!(route_62(ex, user, act: [u64; 5]) false, choose::<62, _>(act, ex),
match deposit(ex, user, act[4]) {
    Ok(()) => Ok(Success::Unit),
    Err(err) => Err(err),
});
handler!(route_91(ex, user, act: u64) false, choose::<91, _>(act, ex),
match deposit(ex, user, *act) {
    Ok(()) => Ok(Success::Unit),
    Err(err) => Err(err),
});

// Keep the sret ABI and observable arguments in the comparison build.
fn main() {
    black_box(evm_guard as *const ());
    let mut ex = Exchange {
        _pad0: [0; 0xb78],
        prior_keys: BTreeSet::new(),
        _pad1: [0; 0x3ca0 - 0xb78 - 24],
        alias_table: IndexMap::with_hasher(SipState::default()),
        _pad2: [0; PAD],
        enabled: true,
    };
    let u = User([1; 20]);
    let a = Act([7; 58]);
    let mut keys = AuxMap::new();
    keys.insert(Key::Token(0));
    use_into_iter_other(keys);
    other::touch_other(&mut ex.alias_table, u);
    let _ = black_box(check2(&ex, u, AuxMap::new(), black_box(1)));
    let _ = black_box(route_14(&mut ex, &u, &Rows(Vec::new())));
    let _ = black_box(route_36(
        &mut ex,
        &u,
        &black_box(TwapRequest {
            prefix: [0; 77],
            flag: false,
        }),
    ));
    let _ = black_box(route_37(&mut ex, &u, &a));
    let _ = black_box(route_38(&mut ex, &u, &a));
    let _ = black_box(route_39(&mut ex, &u, &a));
    let _ = black_box(route_52(
        &mut ex,
        &u,
        &Multi {
            prefix: [0; 3],
            inner: Box::new(inner::Tag::Noop(())),
        },
    ));
    let _ = black_box(route_62(&mut ex, &u, &black_box([7; 5])));
    let _ = black_box(route_68(&mut ex, &u, &a));
    let _ = black_box(route_75(&mut ex, &u, &a));
    let _ = black_box(route_89(&mut ex, &u, &a));
    let _ = black_box(route_91(&mut ex, &u, &black_box(7)));
}
