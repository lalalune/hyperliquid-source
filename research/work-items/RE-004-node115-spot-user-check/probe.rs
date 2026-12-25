//! RE-004 #3908: clean-room model of node #115 FDEs 0x5af1960, 0x22e7f80 and
//! 0x5af1ba0 (566 B each). Names are inferred. Offsets, control flow, error
//! codes and call targets are observed in the target.

mod l1_map {
    use std::collections::{BTreeMap, VecDeque};

    pub type User = [u8; 20];

    /// 184-byte map value: only its size and alignment are observed.
    pub struct Entry(pub [u64; 23]);

    pub mod ring {
        use std::collections::VecDeque;

        /// Called directly in #115 (0x57f8ff0, 0x24cd450).
        #[inline(never)]
        pub fn search<K: Ord, V>(v: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
            v.binary_search_by(|(k, _)| k.cmp(key))
        }
    }

    /// Sorted ring while small; B-tree when the capacity word holds the niche.
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }

    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn contains_key(&self, key: &K) -> bool {
            match self {
                Self::Small(v) => ring::search(v, key).is_ok(),
                Self::Large(m) => m.contains_key(key),
            }
        }
    }

    impl<K: Ord, V> L1Map<K, V> {
        /// Called directly in #115 (0x4dc0590, 0x2db0710).
        #[inline(never)]
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Self::Small(v) => ring::search(v, key)
                    .ok()
                    .and_then(|i| v.get(i))
                    .map(|(_, x)| x),
                Self::Large(m) => m.get(key),
            }
        }
    }
}
use l1_map::{Entry, L1Map, User};

mod user_check {
    use super::l1_map::{Entry, L1Map, User};

    /// Not inlined before ThinLTO: the user is passed by value.
    pub fn blocked(users: &L1Map<User, Entry>, user: User) -> bool {
        users.contains_key(&user)
    }
}

#[rustfmt::skip]
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[usize; 4]>, // ctx +0x10
    pub tokens: Vec<[u64; 43]>,      // ctx +0x28, 0x158-byte rows
    pub pad40: [u64; 3],             // ctx +0x40
    pub status: Status,              // ctx +0x58
    pub pad98: [u64; 50],            // ctx +0x98
}

#[repr(C)]
pub struct Status(pub [u64; 8]);

#[repr(C)]
pub struct Ctx {
    pub pad00: [u64; 2],
    pub meta: SpotMeta,            // +0x10
    pub flag: bool,                // +0x228
    pub pad229: [u8; 7],           // +0x229
    pub pad230: [u64; 92],         // +0x230
    pub limits: L1Map<usize, u64>, // +0x510
}

#[repr(C)]
pub struct StateA {
    pub pad: [u64; 323],           // +0x000
    pub users: L1Map<User, Entry>, // +0xa18
}

#[repr(C)]
pub struct StateB {
    pub pad: [u64; 689],           // +0x000
    pub users: L1Map<User, Entry>, // +0x1588
}

/// Error envelope with a u16 tag; Result::Ok is the niche 0x1a2.
#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    Blocked = 0x1d,
    ZeroSize = 0x62,
    NoLimit = 0x6a,
    OverLimit = 0x6b,
    UnknownSpot = 0x75,
    Flagged = 0x103,
    TokenRefused = 0x192,
    Mode(u8) = 0x193,
    TokenClosed = 0x195,
    Last = 0x1a1,
}

pub enum Open {
    Yes,
    Closed,
    Mode,
}

// GOT slots 0x64e4ec0, 0x64e4ec8, 0x64e4ed0 and 0x64e4ed8 in #115.
extern "Rust" {
    fn spot_halted(ctx: &Ctx, spot: usize) -> bool;
    fn token_open(status: &Status, token: usize) -> Open;
    fn token_refused(status: &Status, token: usize) -> bool;
    fn convert(meta: &SpotMeta, token: usize, sz: u64) -> Option<u64>;
}

pub trait Users {
    fn users(&self) -> &L1Map<User, Entry>;
}

impl Users for StateA {
    fn users(&self) -> &L1Map<User, Entry> {
        &self.users
    }
}

impl Users for StateB {
    fn users(&self) -> &L1Map<User, Entry> {
        &self.users
    }
}

/// # Safety
/// The four external functions must have Rust ABI definitions.
#[inline(always)]
unsafe fn check<S: Users>(
    ctx: &Ctx,
    user: &User,
    spot: usize,
    sz: u64,
    flag: bool,
    state: &S,
) -> Result<(), L1Err> {
    if sz == 0 {
        return Err(L1Err::ZeroSize);
    }
    if spot_halted(ctx, spot) {
        return Err(L1Err::UnknownSpot);
    }
    if flag {
        return Err(L1Err::Flagged);
    }
    let token: usize;
    if user_check::blocked(state.users(), *user) {
        return Err(L1Err::Blocked);
    }
    token = ctx.meta.base_token(spot);
    match token_open(&ctx.meta.status, token) {
        Open::Yes => {}
        Open::Closed => return Err(L1Err::TokenClosed),
        Open::Mode => {
            if ctx.flag {
                return Err(L1Err::Mode(7));
            }
        }
    }
    if token_refused(&ctx.meta.status, token) {
        return Err(L1Err::TokenRefused);
    }
    let Some(&max) = ctx.limits.get(&token) else {
        return Err(L1Err::NoLimit);
    };
    match convert(&ctx.meta, token, sz) {
        Some(x) if x <= max / 2 => {}
        _ => return Err(L1Err::OverLimit),
    }
    Ok(())
}

/// Target 0x5af1960 and its copy 0x22e7f80.
///
/// # Safety
/// See `check`.
#[no_mangle]
pub unsafe fn check_a(
    ctx: &Ctx,
    user: &User,
    spot: usize,
    sz: u64,
    flag: bool,
    state: &StateA,
) -> Result<(), L1Err> {
    check(ctx, user, spot, sz, flag, state)
}

/// Target 0x5af1ba0.
///
/// # Safety
/// See `check`.
#[no_mangle]
pub unsafe fn check_b(
    ctx: &Ctx,
    user: &User,
    spot: usize,
    sz: u64,
    flag: bool,
    state: &StateB,
) -> Result<(), L1Err> {
    check(ctx, user, spot, sz, flag, state)
}
