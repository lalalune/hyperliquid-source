//! RE-010. User abstraction arms for node #115. Reuse the MIT
//! fallible-handlers experiment for the shared admission prefix.
//! Compare each linked instance of the six handlers and authorize.
//! Timed entries use a separate crate to bind their distinct callees.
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
}

// A 24-byte ordered set, consumed by the second check.
type AuxMap = BTreeSet<Key>;

#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    NotRegistered(User, User) = 0xeb,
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
pub struct Action<T> {
    prefix: [u8; 40],
    account: User,
    mode: T,
}
#[inline(never)]
fn authorize(ex: &Exchange, caller: &User, account: &User) -> Result<User, ActionError> {
    let owner = registered(ex, *account);
    if owner == Some(*caller) {
        Ok(*account)
    } else {
        Err(ActionError::NotRegistered(*caller, *account))
    }
}
#[inline(never)]
fn update(
    ex: &mut Exchange,
    mut target: User,
    caller: &User,
    mode: u32,
    flag: bool,
) -> Result<(), ActionError> {
    black_box((ex, &mut target, caller, mode, flag));
    black_box(Ok(()))
}
handler!(route_73(ex, user, a: Action<[u8;2]>), perform_73(a, user, ex));
#[inline(never)]
pub fn inner_73(a: &Action<[u8; 2]>, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let user = &user;
    let target = if a.account == *user {
        *user
    } else {
        authorize(ex, user, &a.account)?
    };
    let mode = a.mode[1].wrapping_add(1);
    let caller = *user;
    update(ex, target, &caller, u32::from(mode), true)?;
    Ok(Success::Unit)
}
handler!(route_76(ex, user, a: Action<[u8;2]>), perform_76(a, user, ex));
#[inline(never)]
pub fn inner_76(a: &Action<[u8; 2]>, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let user = &user;
    let target = if a.account == *user {
        *user
    } else {
        authorize(ex, user, &a.account)?
    };
    let mode = a.mode[1];
    let caller = *user;
    update(ex, target, &caller, u32::from(mode) * 3 + 1, true)?;
    Ok(Success::Unit)
}
handler!(route_77(ex, user, a: Action<u32>), perform_77(a, user, ex));
#[inline(never)]
pub fn inner_77(a: &Action<u32>, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let user = &user;
    let target = if a.account == *user {
        *user
    } else {
        authorize(ex, user, &a.account)?
    };
    let mode = a.mode;
    let caller = *user;
    update(ex, target, &caller, mode, true)?;
    Ok(Success::Unit)
}
#[inline(always)]
fn registered(ex: &Exchange, who: User) -> Option<User> {
    let lookup = who;
    ex.alias_table.get(&lookup).copied()
}
#[inline(always)]
fn perform_73(a: &Action<[u8; 2]>, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    let target = if a.account == *user {
        *user
    } else {
        authorize(ex, user, &a.account)?
    };
    let mode = u32::from(a.mode[1].wrapping_add(1));
    update(ex, target, user, mode, true)?;
    Ok(Success::Unit)
}

#[inline(always)]
fn perform_76(a: &Action<[u8; 2]>, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    let target = if a.account == *user {
        *user
    } else {
        authorize(ex, user, &a.account)?
    };
    let mode = u32::from(a.mode[1]) * 3 + 1;
    update(ex, target, user, mode, true)?;
    Ok(Success::Unit)
}

#[inline(always)]
fn perform_77(a: &Action<u32>, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    let target = if a.account == *user {
        *user
    } else {
        authorize(ex, user, &a.account)?
    };
    let mode = a.mode;
    update(ex, target, user, mode, true)?;
    Ok(Success::Unit)
}

fn main() {
    let mut ex = Exchange {
        _pad0: [0; 0xb78],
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
    black_box(update as *const ());
    black_box(authorize as *const ());
    black_box(inner_73 as *const ());
    let _ = black_box(route_73(
        &mut ex,
        &u,
        &black_box(Action {
            prefix: [0; 40],
            account: u,
            mode: [0; 2],
        }),
    ));
    black_box(inner_76 as *const ());
    let _ = black_box(route_76(
        &mut ex,
        &u,
        &black_box(Action {
            prefix: [0; 40],
            account: u,
            mode: [0; 2],
        }),
    ));
    black_box(inner_77 as *const ());
    let _ = black_box(route_77(
        &mut ex,
        &u,
        &black_box(Action {
            prefix: [0; 40],
            account: u,
            mode: 0,
        }),
    ));
}
