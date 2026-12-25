#![forbid(unsafe_code)]
//! State fields and call boundaries shared by the claim and move handlers.

use std::hint::black_box;

use hl_re004_moves_names::UNCAPPED;

use crate::err::L1Err;
use crate::qtys::{Amount, SignedNtl};
use crate::rows::{Row, Rows};
use crate::small_map::SmallMap;

pub type User = [u8; 20];

/// Every call boundary may unwind, as the call sites in the target's LSDA assume.
#[inline(always)]
pub fn boundary() {
    assert!(black_box(true));
}

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 6],           // +0x00
    pub name: String,              // +0x30
    pub sz_decimals: u8,           // +0x48
    pub wei_decimals: u8,          // +0x49
    pub pad4a: [u8; 0x158 - 0x4a], // +0x4a
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[u64; 4]>,   // +0x00
    pub token_infos: Vec<TokenInfo>, // +0x18
}

/// Spot ledger at state `+0x80`.
#[repr(C)]
pub struct Ledger {
    pub chain: u32,          // +0x00
    pub chain_sub: u64,      // +0x08
    pub meta: SpotMeta,      // +0x10
    pub pad40: [u64; 75],    // +0x40
    pub scales: SmallMap,    // +0x298
    pub pad2b8: [u64; 79],   // +0x2b8
    pub burnt: TotalsMap,    // +0x530
}

#[repr(C)]
pub struct Books {
    pub words: [u64; 2],
}

/// 12-byte time value.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time(pub [u32; 3]);

#[repr(C)]
pub struct Context {
    pub tag: u32,        // +0x00
    pub a: u64,          // +0x08
    pub pad10: [u64; 3], // +0x10
    pub b: u64,          // +0x28
    pub pad30: [u64; 6], // +0x30
    pub time: Time,      // +0x60
}

/// Event value (0xb0 B). Only the variants built here carry fields.
#[rustfmt::skip]
pub enum Event {
    V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16,
    Claimed { amount: f64, name: String },
    V18,
    Largest(String, [u64; 19]),
}

/// Boundary for `0x421dc00` (body not modelled).
#[inline(never)]
pub(crate) fn event_hash(kind: u8, b: u64, a: u64, index: u64) -> [u64; 4] {
    boundary();
    black_box(index);
    black_box((kind, b, a));
    black_box([0; 4])
}

impl Context {
    pub fn hash(&self, kind: u8) -> [u64; 4] {
        if self.tag == 1 { event_hash(kind, self.b, self.a, 0) } else { [0; 4] }
    }
}

#[repr(C)]
pub struct SinkA(pub [u8; 64]);

#[repr(C)]
pub struct SinkB(pub [u8; 64]);

impl SinkA {
    /// Boundary for `0x3fbb2a0` (body not modelled).
    #[inline(never)]
    pub fn send(&mut self, users: Vec<User>, time: &Time, hash: &[u64; 4], event: Event) {
        boundary();
        black_box((&mut self.0, users.as_ptr(), time, hash, &event as *const Event as usize));
    }
}

impl SinkB {
    /// Boundary for `0x51fb310` (body not modelled).
    #[inline(never)]
    pub fn send(&mut self, users: Vec<User>, time: &Time, hash: &[u64; 4], event: Event) {
        boundary();
        black_box((users.as_ptr(), &mut self.0, time, hash, &event as *const Event as usize));
    }
}

impl StateA {
    /// Add an amount to the user's totals (0x2a8a8e0 in the node, rebuilt in RE-004-i3908-b6-user-totals).
    #[inline(never)]
    pub(crate) fn accrue(&mut self, user: &User, amount: SignedNtl, net: Option<SignedNtl>) {
        let row = self.rows.row_mut(*user);
        row.gross += SignedNtl(amount.0 / 10_000);
        row.net += SignedNtl(net.map_or(amount.0, |n| n.0) / 10_000);
    }
}
#[inline(never)]
pub(crate) fn accrue_more(state: &mut StateA, user: &User, amount: SignedNtl, net: SignedNtl) {
    state.accrue(user, SignedNtl(1), None);
    state.accrue(user, amount, Some(net));
}

/// Clearinghouse row (0x510 B stride).
#[repr(C)]
pub struct Dex {
    pub pad00: [u64; 11],
    pub token: usize, // +0x58
    pub pad60: [u64; 150],
}

/// Clearinghouses at state `+0x7c0` (or `+0x1330`); its shared part starts at `+0x18`.
#[repr(C)]
pub struct Dexes {
    pub rows: Vec<Dex>,
    pub shared: Shared,
}

#[repr(C)]
pub struct Shared(pub [u64; 50]);

impl Shared {
    /// Boundary for `0x3c17fc0` (body not modelled).
    #[inline(never)]
    pub fn take_rewards(&mut self, mut user: User, meta: &SpotMeta) -> Result<Vec<(usize, u64)>, L1Err> {
        boundary();
        black_box(&mut user);
        black_box((&mut self.0, meta as *const _ as usize));
        black_box(Ok(Vec::new()))
    }
}

#[repr(C)]
pub struct StateA {
    pub context: Context, // +0x000
    pub pad70: [u64; 2],
    pub ledger: Ledger, // +0x080
    pub pad5d8: [u64; 61],
    pub dexes: Dexes, // +0x7c0
    pub pad968: [u64; 0],
    pub rows: Rows, // +0x968
    pub pad9b0: [u8; 490],
    pub kind: u8,    // +0xb9a
    pub sink: SinkA, // +0xb9b
    pub padbdb: [u8; 5],
    pub padbe0: [u64; 1503],
    pub books: Books, // +0x3ad8
}

#[repr(C)]
pub struct StateB {
    pub context: Context, // +0x000
    pub pad70: [u64; 2],
    pub ledger: Ledger, // +0x080
    pub pad5d8: [u64; 61],
    pub sink: SinkB, // +0x7c0
    pub pad800: [u64; 358],
    pub dexes: Dexes, // +0x1330
    pub pad14d8: [u64; 0],
    pub rows: Rows, // +0x14d8
    pub pad1520: [u8; 490],
    pub kind: u8, // +0x170a
    pub pad170b: [u8; 5],
    pub pad1710: [u64; 1511],
    pub books: Books, // +0x4648
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Ledger, scales) == 0x298 && offset_of!(Ledger, burnt) == 0x530);
    assert!(size_of::<Row>() == 0xa0 && offset_of!(Row, flag) == 0x3e);
    assert!(offset_of!(StateA, dexes) == 0x7c0 && offset_of!(StateA, rows) == 0x968);
    assert!(offset_of!(StateA, kind) == 0xb9a && offset_of!(StateA, sink) == 0xb9b);
    assert!(offset_of!(StateA, books) == 0x3ad8 && size_of::<Dex>() == 0x510);
    assert!(offset_of!(StateB, sink) == 0x7c0 && offset_of!(StateB, dexes) == 0x1330);
    assert!(offset_of!(StateB, rows) == 0x14d8 && offset_of!(StateB, kind) == 0x170a);
    assert!(offset_of!(StateB, books) == 0x4648);
};

/// Stand-in for the keyed totals map whose entry helpers are `0x4dc0cd0` and
/// `0x4da6840` (bodies not modelled).
#[repr(C)]
pub struct TotalsMap {
    pub words: [u64; 4],
    pub value: Amount,
}

pub enum TotalsEntry<'a> {
    Vacant(&'a mut TotalsMap, [usize; 3]),
    Occupied(&'a mut TotalsMap, [usize; 3]),
}

impl TotalsMap {
    #[inline(never)]
    pub(crate) fn entry(&mut self, key: usize) -> TotalsEntry<'_> {
        boundary();
        if black_box(key) == 0 {
            TotalsEntry::Vacant(self, black_box([key; 3]))
        } else {
            TotalsEntry::Occupied(self, black_box([key; 3]))
        }
    }
}

impl<'a> TotalsEntry<'a> {
    #[inline(never)]
    pub(crate) fn or_default(mut self) -> &'a mut Amount {
        boundary();
        black_box(&mut self);
        match self {
            Self::Vacant(map, _) | Self::Occupied(map, _) => &mut map.value,
        }
    }
}

/// Boundary for `0x3bfa910` (body not modelled).
#[inline(never)]
pub(crate) fn record(ledger: &mut Ledger, mut user: User, token: usize, kind: u32, amount: u64, c: u64) {
    boundary();
    black_box(&mut user);
    black_box((ledger as *mut _ as usize, token, kind, amount, c));
}

/// Boundary for `0x3bf4b00` (body not modelled).
#[inline(never)]
pub fn can_spend(ledger: &mut Ledger, mut user: User, token: usize, amount: u64) -> bool {
    boundary();
    black_box(&mut user);
    black_box((ledger as *const _ as usize, token, amount));
    black_box(true)
}

/// Boundary for `0x421b2e0` (body not modelled).
#[inline(never)]
pub fn token_name(token: usize, meta: &SpotMeta) -> String {
    boundary();
    black_box(meta as *const _ as usize);
    black_box(String::with_capacity(token))
}

/// Boundary for `0x3bf61d0` (body not modelled).
#[inline(never)]
pub fn token_px<'a>(ledger: &'a Ledger, token: usize, books: &'a Books) -> Option<&'a u64> {
    boundary();
    black_box((ledger as *const _ as usize, token));
    black_box(books.words.first())
}

/// Boundary for `0x434f790` (body not modelled).
#[inline(never)]
pub fn amount_ntl(amount: u64, token: usize, px: &u64, up: bool, meta: &SpotMeta) -> Option<u64> {
    boundary();
    black_box((amount, token, px, up, meta as *const _ as usize));
    black_box(Some(amount))
}

impl SpotMeta {
    /// Boundary for `0x3c49360` (body not modelled).
    #[inline(never)]
    pub fn quote_per_unit(&self, token: usize) -> u64 {
        boundary();
        black_box((self as *const _ as usize, token));
        black_box(1)
    }

    /// Amount in units of the token.
    pub fn units(&self, token: usize, amount: u64) -> f64 {
        amount as f64 / POW10[usize::from(self.token(token).wei_decimals)]
    }
}

/// Powers of ten by repeated multiplication (table `0x7cab68`).
static POW10: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};

impl Ledger {
    /// Quote wei per token unit used for the entry notional.
    pub fn scale(&self, token: usize) -> u64 {
        match self.scales.get(&token) {
            Some(&scale) => scale,
            None => self.meta.quote_per_unit(token),
        }
    }

    /// Signed quote amount of a token amount.
    #[inline]
    pub fn signed_ntl(&self, books: &Books, token: usize, amount: u64) -> SignedNtl {
        SignedNtl::from_unsigned(self.token_ntl(books, token, amount))
    }

    /// Quote amount of a token amount, capped for tokens other than quote and `HYPE`.
    #[inline(always)]
    fn token_ntl(&self, books: &Books, token: usize, amount: u64) -> u64 {
        if token == 0 {
            return amount / 100;
        }
        let Some(px) = token_px(self, token, books) else { return 0 };
        let ntl = amount_ntl(amount, token, px, false, &self.meta).unwrap_or(0);
        if token == 1 || self.meta.token(token).name == UNCAPPED {
            ntl
        } else {
            ntl.min(10_000_000_000_000_000)
        }
    }
}

#[inline(never)]
pub(crate) fn hash_aux(kind: u8, a: u64) -> [u64; 4] {
    event_hash(kind, a, a, a)
}

#[inline(never)]
pub fn anchor() {
    black_box(accrue_more as fn(&mut StateA, &User, SignedNtl, SignedNtl));
    black_box(hash_aux as fn(u8, u64) -> [u64; 4]);
}
