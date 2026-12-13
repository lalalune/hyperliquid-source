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
    pub _a: [u8; 0x7b8],
    pub allow4: bool,
    pub other: u8,
    pub _b: [u8; 0xb78 - 0x7ba],
    pub prior_keys: BTreeSet<User>,
    pub _pad1: [u8; 0x3ca0 - 0xb78 - 24],
    pub alias_table: IndexMap<User, User, SipState>,
    pub _c: [u8; 0x42ac - 0x3ca0 - size_of::<IndexMap<User, User, SipState>>()],
    pub disabled: bool,
}

// A 24-byte ordered set, consumed by the second check.
type AuxMap = BTreeSet<Key>;

use rates::{parse_fee, ActionError};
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
    ($name:ident($ex:ident,$user:ident,$act:ident:$ty:ty), $sink:expr) => {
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
            let reducing = false;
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
pub struct Sub {
    token: String,
    amount: String,
    account: User,
    direction: bool,
}
#[repr(C)]
pub struct Builder {
    rate: String,
    prefix: [u8; 40],
    builder: User,
}
#[repr(C)]
pub struct System {
    fee: u64,
    builder: User,
}
#[repr(C)]
pub struct Multi {
    signers: String,
}
#[repr(C)]
pub struct Reader<'a> {
    input: &'a str,
    start: usize,
    index: usize,
    raw: &'a str,
}
#[repr(C)]
pub struct Summary {
    _pad: [u8; 60],
    class: u8,
}
#[inline(never)]
fn summary(ex: &Exchange, mut user: User) -> &Summary {
    black_box((ex, &mut user));
    black_box(&Summary {
        _pad: [0; 60],
        class: 0,
    })
}
#[inline(always)]
fn permitted(ex: &Exchange, user: User) -> bool {
    let class = summary(ex, user).class;
    if class == 4 {
        ex.allow4
    } else {
        u8::from(class < 3) | ex.other != 0
    }
}
#[inline(never)]
fn approve(
    ex: &mut Exchange,
    mut user: User,
    mut builder: User,
    fee: u64,
) -> Result<(), ActionError> {
    black_box((ex, &mut user, &mut builder, fee));
    black_box(Ok(()))
}
#[inline(never)]
fn decode(mut reader: Reader) -> Result<Option<Payload>, Box<usize>> {
    black_box(&mut reader);
    black_box(Ok(None))
}
#[inline(never)]
fn convert(
    ex: &mut Exchange,
    user: &User,
    mut payload: Option<Payload>,
) -> Result<(), ActionError> {
    black_box((ex, user, &mut payload));
    black_box(Ok(()))
}

#[inline(never)]
fn linked(ex: &mut Exchange, user: &User, a: &Sub) -> Result<(), ActionError> {
    black_box((ex, user, a));
    black_box(Ok(()))
}
const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
#[inline(always)]
fn parse(text: &str) -> Result<Option<Payload>, Box<usize>> {
    decode(Reader {
        input: text,
        start: 0,
        index: 0,
        raw: text,
    })
}
pub struct Payload {
    pub keys: BTreeSet<User>,
    pub threshold: usize,
}

handler!(route_33(ex,user,a:Sub),perform_33(a,user,ex));
#[inline(never)]
pub fn inner_33(a: &Sub, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_33(a, &user, ex)
}
#[inline(always)]
fn perform_33(a: &Sub, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    if ex.disabled {
        return Err(ActionError::Disabled);
    }
    if !permitted(ex, *user) || !permitted(ex, a.account) {
        return Err(ActionError::Class);
    }
    linked(ex, user, a)?;
    return Ok(Success::Unit);
}

handler!(route_53(ex,user,a:Multi),perform_53(a,user,ex));
#[inline(never)]
pub fn inner_53(a: &Multi, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_53(a, &user, ex)
}
#[inline(always)]
fn perform_53(a: &Multi, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    let s = &a.signers;
    if s.len().min(1001) == 1001 {
        return Err(ActionError::TooLong(s));
    }
    let data = parse(s).map_err(|e| ActionError::Json(e))?;
    match convert(ex, user, data) {
        Ok(()) => Ok(Success::Unit),
        Err(e) => return Err(e),
    }
}

handler!(route_54(ex,user,a:Builder),perform_54(a,*user,ex));
#[inline(never)]
pub fn inner_54(a: &Builder, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_54(a, user, ex)
}
#[inline(always)]
fn perform_54(a: &Builder, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let s = &a.rate;
    if s.len().min(101) == 101 {
        return Err(ActionError::TooLong(s));
    }
    let fee = parse_fee(s)?;
    approve(ex, user, a.builder, fee)?;
    Ok(Success::Unit)
}

handler!(route_70(ex,user,a:System),perform_70(a,*user,ex));
#[inline(never)]
pub fn inner_70(a: &System, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_70(a, user, ex)
}
#[inline(always)]
fn perform_70(a: &System, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let fee = a.fee;
    let builder = a.builder;
    if fee < LIMIT {
        approve(ex, user, builder, fee)?;
    } else {
        return Err(ActionError::Overflow(fee));
    }
    Ok(Success::Unit)
}
fn main() {
    let mut ex = Exchange {
        _a: [0; 0x7b8],
        allow4: false,
        other: 0,
        _b: [0; 0xb78 - 0x7ba],
        prior_keys: BTreeSet::new(),
        _pad1: [0; 0x3ca0 - 0xb78 - 24],
        alias_table: IndexMap::with_hasher(SipState::default()),
        _c: [0; 0x42ac - 0x3ca0 - size_of::<IndexMap<User, User, SipState>>()],
        disabled: false,
    };
    let u = User([1; 20]);

    let mut keys = AuxMap::new();
    keys.insert(Key::Token(0));
    use_into_iter_other(keys);
    other::touch_other(&mut ex.alias_table, u);
    let _ = black_box(check2(&ex, u, AuxMap::new(), black_box(1)));
    black_box(summary as *const ());
    black_box(approve as *const ());
    black_box(decode as *const ());
    black_box(convert as *const ());

    black_box(linked as *const ());
    black_box(inner_33 as *const ());
    let _ = black_box(route_33(
        &mut ex,
        &u,
        &black_box(Sub {
            token: String::new(),
            amount: String::new(),
            account: u,
            direction: true,
        }),
    ));
    black_box(inner_53 as *const ());
    let _ = black_box(route_53(
        &mut ex,
        &u,
        &black_box(Multi {
            signers: String::new(),
        }),
    ));
    black_box(inner_54 as *const ());
    let _ = black_box(route_54(
        &mut ex,
        &u,
        &black_box(Builder {
            rate: String::new(),
            prefix: [0; 40],
            builder: u,
        }),
    ));
    black_box(inner_70 as *const ());
    let _ = black_box(route_70(
        &mut ex,
        &u,
        &black_box(System { fee: 1, builder: u }),
    ));
}
