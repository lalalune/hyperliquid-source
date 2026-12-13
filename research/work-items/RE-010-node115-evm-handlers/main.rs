//! RE-010. Compare node #115 handlers 18, 56, 58, 65 and 67.
//! Reuse the MIT admission prefix from the user-abstraction experiment.
//! The exchange calls below only retain argument and result shapes.
#![forbid(unsafe_code)]

mod other;

use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::hash::{BuildHasher, Hasher};
use std::hint::black_box;
use std::mem::MaybeUninit;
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

// Fields and padding cover only accesses in these handlers.
#[repr(C)]
pub struct Exchange {
    pub _a: [u8; 0xb8],
    pub tokens: usize,
    pub _b: [u8; 0xb78 - 0xc0],
    pub prior_keys: BTreeSet<User>,
    pub _c: [u8; 0xb9a - 0xb78 - 24],
    pub mode: u8,
    pub _d: [u8; 0x37d9 - 0xb9b],
    pub flag: bool,
    pub _e: [u8; 0x3ca0 - 0x37da],
    pub alias_table: IndexMap<User, User, SipState>,
    pub _after: [u8; 0x3ff8 - 0x3ca0 - size_of::<IndexMap<User, User, SipState>>()],
    pub evm: Evm,
    pub _tail: [u8; 0x42ad - 0x3ff8 - size_of::<Evm>()],
    pub enabled: bool,
}

// A 24-byte ordered set, consumed by the second check.
type AuxMap = BTreeSet<Key>;

// Explicit stores to the first sixteen bytes vary even for the same tag.
// Leave the other bytes unspecified. No uninitialized bytes are read.
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Disabled = 0x91,
    EvmDisabled = 0x92,
    BadToken(MaybeUninit<[u8; 6]>, MaybeUninit<usize>) = 0xfa,
    Overflow([u8; 6], u64) = 0x154,
    Zero(MaybeUninit<[u8; 6]>, MaybeUninit<u64>) = 0x172,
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

macro_rules! handler {
    ($name:ident($ex:ident,$user:ident,$act:ident:$ty:ty,$reducing:expr), $sink:expr) => {
        #[inline(never)]
        pub fn $name($ex: &mut Exchange, $user: &User, $act: $ty) -> ActionResultWrap {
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
            let reducing = $reducing;
            if !reducing && ($ex.prior_keys.contains($user) || $ex.prior_keys.contains(&effective))
            {
                return Err(ActionError::PriorKey);
            }
            let keys = AuxMap::new();
            check1($ex, &effective, &keys)?;
            check2($ex, effective, keys, reducing as u8)?;
            $sink
        }
    };
}

#[repr(C)]
pub struct Frozen {
    token: usize,
    address: User,
}
#[repr(C)]
pub struct Finalize {
    pair: [u64; 2],
    token: usize,
}
#[repr(C)]
pub struct BoleInput {
    amount: [u64; 2],
    token: usize,
    kind: u8,
}
#[repr(C)]
pub struct Bole {
    amount: Option<u64>,
    token: usize,
    kind: u8,
}
#[inline(never)]
fn deploy(ex: &mut Exchange, user: &User, other: &User, token: usize) -> Result<(), ActionError> {
    black_box((ex, user, other, token));
    black_box(Ok(()))
}
#[inline(never)]
fn finalize(
    ex: &mut Exchange,
    user: &User,
    token: usize,
    pair: &[u64; 2],
) -> Result<(), ActionError> {
    black_box((ex, user, token, pair));
    black_box(Ok(()))
}
#[inline(never)]
fn schedule(ex: &mut Exchange, mut user: User, time: Option<u64>) -> Result<(), ActionError> {
    black_box((ex, &mut user, time));
    black_box(Ok(()))
}
#[inline(never)]
fn bole(ex: &mut Exchange, mut user: User, mut data: Bole) -> Result<(), ActionError> {
    black_box((ex, &mut user, &mut data));
    black_box(Ok(()))
}
// Opaque map projection for the entry and or_default calls.
pub struct Evm(Row);
#[repr(C)]
pub struct Row {
    prefix: [u8; 28],
    kind: u8,
}
pub struct Entry<'a>(&'a mut Evm, [u64; 7]);
#[inline(never)]
fn entry(m: &mut Evm, mut user: User) -> Entry<'_> {
    black_box((&mut user, &mut m.0));
    black_box(Entry(m, [0; 7]))
}
#[inline(never)]
fn or_default(item: Entry<'_>) -> &mut Row {
    black_box(item.1);
    black_box(&mut item.0 .0)
}
const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
#[inline(always)]
fn convert(ex: &Exchange, a: &BoleInput) -> Result<(Option<u64>, usize, u8), Guard> {
    let token = a.token;
    if token >= ex.tokens {
        return Err(Guard::Token);
    }
    let kind = a.kind;
    let amount = if a.amount[0] != 0 {
        let x = a.amount[1];
        if x >= LIMIT {
            return Err(Guard::Overflow(x));
        }
        if x == 0 {
            return Err(Guard::Zero);
        }
        Some(x)
    } else {
        None
    };
    Ok((amount, token, kind))
}
#[repr(u16)]
enum Guard {
    Token = 0xfa,
    Overflow(u64) = 0x154,
    Zero = 0x172,
}
impl From<Guard> for ActionError {
    #[inline(always)]
    fn from(g: Guard) -> Self {
        match g {
            Guard::Token => Self::BadToken(MaybeUninit::new([0; 6]), MaybeUninit::uninit()),
            Guard::Zero => Self::Zero(MaybeUninit::new([0; 6]), MaybeUninit::uninit()),
            Guard::Overflow(x) => Self::Overflow([0; 6], x),
        }
    }
}
#[inline(always)]
fn send_bole(ex: &mut Exchange, user: User, a: &BoleInput) -> Result<(), ActionError> {
    match convert(ex, a) {
        Ok((amount, token, kind)) => bole(
            ex,
            user,
            Bole {
                amount,
                token,
                kind,
            },
        ),
        Err(err) => Err(err.into()),
    }
}
#[inline(always)]
fn change(ex: &mut Exchange, user: User, kind: u8) -> Result<(), ActionError> {
    if !ex.enabled {
        return Err(ActionError::EvmDisabled);
    }
    if kind != 2 {
        or_default(entry(&mut ex.evm, user)).kind = kind;
    }
    Ok(())
}

handler!(route_58(ex,user,a:&Frozen,false),perform_58(a,user,ex));
#[inline(never)]
pub fn inner_58(a: &Frozen, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    perform_58(a, user, ex)
}
#[inline(always)]
fn perform_58(a: &Frozen, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    let token = a.token;
    if token >= ex.tokens {
        return Err(ActionError::BadToken(
            MaybeUninit::uninit(),
            MaybeUninit::new(token),
        ));
    }
    deploy(ex, user, &a.address, token)?;
    Ok(Success::Unit)
}

handler!(route_67(ex,user,a:&Finalize,false),perform_67(a,user,ex));
#[inline(never)]
pub fn inner_67(a: &Finalize, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    perform_67(a, user, ex)
}
#[inline(always)]
fn perform_67(a: &Finalize, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    if !ex.flag && ex.mode == 3 {
        return Err(ActionError::Disabled);
    }
    let token = a.token;
    if token >= ex.tokens {
        return Err(ActionError::BadToken(
            MaybeUninit::uninit(),
            MaybeUninit::uninit(),
        ));
    }
    finalize(ex, user, token, &a.pair)?;
    Ok(Success::Unit)
}

handler!(route_18(ex,user,a:Option<u64>,true),perform_18(&a,*user,ex));
#[inline(never)]
pub fn inner_18(a: &Option<u64>, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_18(a, user, ex)
}
#[inline(always)]
fn perform_18(a: &Option<u64>, user: User, ex: &mut Exchange) -> ActionResultWrap {
    if a.filter(|t| *t >= LIMIT).is_some() {
        return Err(ActionError::Overflow([0; 6], 1));
    }
    schedule(ex, user, *a)?;
    Ok(Success::Unit)
}

handler!(route_56(ex,user,a:&BoleInput,false),perform_56(a,*user,ex));
#[inline(never)]
pub fn inner_56(a: &BoleInput, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_56(a, user, ex)
}
#[inline(always)]
fn perform_56(a: &BoleInput, user: User, ex: &mut Exchange) -> ActionResultWrap {
    send_bole(ex, user, a)?;
    Ok(Success::Unit)
}

handler!(route_65(ex,user,a:u32,false),perform_65(&a,*user,ex));
#[inline(never)]
pub fn inner_65(a: &u32, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_65(a, user, ex)
}
#[inline(always)]
fn perform_65(a: &u32, user: User, ex: &mut Exchange) -> ActionResultWrap {
    change(ex, user, *a as u8)?;
    Ok(Success::Unit)
}
fn main() {
    let mut ex = Exchange {
        _a: [0; 0xb8],
        tokens: 1,
        _b: [0; 0xb78 - 0xc0],
        prior_keys: BTreeSet::new(),
        _c: [0; 0xb9a - 0xb78 - 24],
        mode: 0,
        _d: [0; 0x37d9 - 0xb9b],
        flag: false,
        _e: [0; 0x3ca0 - 0x37da],
        alias_table: IndexMap::with_hasher(SipState::default()),
        _after: [0; 0x3ff8 - 0x3ca0 - size_of::<IndexMap<User, User, SipState>>()],
        evm: Evm(Row {
            prefix: [0; 28],
            kind: 0,
        }),
        _tail: [0; 0x42ad - 0x3ff8 - size_of::<Evm>()],
        enabled: true,
    };
    let u = User([1; 20]);

    let mut keys = AuxMap::new();
    keys.insert(Key::Token(0));
    use_into_iter_other(keys);
    other::touch_other(&mut ex.alias_table, u);
    let _ = black_box(check2(&ex, u, AuxMap::new(), black_box(1)));
    black_box(entry as *const ());
    black_box(or_default as *const ());
    black_box(deploy as *const ());
    black_box(finalize as *const ());
    black_box(schedule as *const ());
    black_box(bole as *const ());
    black_box(inner_58 as *const ());
    let _ = black_box(route_58(
        &mut ex,
        &u,
        &black_box(Frozen {
            token: 0,
            address: u,
        }),
    ));
    black_box(inner_67 as *const ());
    let _ = black_box(route_67(
        &mut ex,
        &u,
        &black_box(Finalize {
            token: 0,
            pair: [0; 2],
        }),
    ));
    black_box(inner_18 as *const ());
    let _ = black_box(route_18(&mut ex, &u, black_box(Some(1))));
    black_box(inner_56 as *const ());
    let _ = black_box(route_56(
        &mut ex,
        &u,
        &black_box(BoleInput {
            token: 0,
            amount: [0; 2],
            kind: 1,
        }),
    ));
    black_box(inner_65 as *const ());
    let _ = black_box(route_65(&mut ex, &u, black_box(1)));
}
