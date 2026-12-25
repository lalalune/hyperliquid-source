//! State fields that the function reads, and the boundaries of its callees.
use books::Books;
use crate::err::L1Error;
use crate::genesis::SinkB;
use crate::rows::Rows;
use crate::small_map::L1Map;
use crate::spot_meta::SpotMeta;
use std::hint::black_box;

pub type User = [u8; 20];

/// Every boundary may unwind, as the exception table of the node assumes.
#[inline(always)]
fn boundary() { assert!(black_box(true)); }

#[repr(C)]
pub struct Ledger { _p: [u64; 2], pub meta: SpotMeta }
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time(pub [u32; 3]);
#[repr(C)]
pub struct Context { pub tag: u32, pub index: u64, _p: [u64; 3], pub height: u64, _q: [u64; 6], pub time: Time }

/// Event of the log (0xb0 bytes); only the variant that is built here carries its fields.
pub enum Event { V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, Genesis { token: String, amount: f64 }, V17, Largest(String, [u64; 19]) }

/// Hash of the transaction (0x421dc00).
#[inline(never)]
pub(crate) fn event_hash(kind: u8, height: u64, index: u64, sub: u64) -> [u64; 4] {
    boundary();
    black_box(sub);
    black_box((kind, height, index));
    black_box([0; 4])
}
impl Context {
    pub fn hash(&self, kind: u8) -> [u64; 4] { if self.tag == 1 { event_hash(kind, self.height, self.index, 0) } else { [0; 4] } }
}

#[repr(C)]
pub struct SinkA(pub [u8; 1]);
impl SinkA {
    /// Event log of the shorter layout (0x3fbb2a0).
    #[inline(never)]
    pub fn send(&mut self, users: Vec<User>, time: &Time, hash: &[u64; 4], event: Event) {
        boundary();
        black_box((&mut self.0, users.as_ptr(), time, hash, &event as *const Event as usize));
    }
}

#[repr(C)]
pub struct Shares(pub [u64; 8]);
/// Balances of the genesis and the price that the pairs of the token get.
pub struct Checked { pub balances: L1Map<User, u64>, pub px: u64 }
/// Genesis on the ledger (0x3bf5120).
#[inline(never)]
pub fn ledger_genesis(ledger: &mut Ledger, mode: u8, token: usize, max_supply: u64, no_hyperliquidity: bool, shares: &mut Shares) -> Result<Checked, L1Error> {
    boundary();
    black_box((ledger as *mut _ as usize, mode, token, max_supply, no_hyperliquidity, &mut shares.0));
    black_box(Err(L1Error::InvalidSpot(token)))
}
/// Name of a token (0x421b2e0).
#[inline(never)]
pub fn token_name(token: usize, meta: &SpotMeta) -> String {
    boundary();
    black_box(meta as *const _ as usize);
    black_box(String::with_capacity(token))
}

#[repr(C)]
pub struct StateA {
    pub context: Context, _p0: [u64; 2], pub ledger: Ledger, _p1: [u8; 0x968 - 0xc0], pub rows: Rows, _p2: [u8; 0xb9a - 0x968 - std::mem::size_of::<Rows>()], pub kind: u8, pub sink: SinkA,
    _p3: [u8; 0xd88 - 0xb9c], pub shares: Shares, _p4: [u8; 0x3ad8 - 0xdc8], pub books: Books,
}
#[repr(C)]
pub struct StateB {
    pub context: Context, _p0: [u64; 2], pub ledger: Ledger, _p1: [u8; 0x7c0 - 0xc0], pub sink: SinkB, _p2: [u8; 0x14d8 - 0x7c0 - std::mem::size_of::<SinkB>()], pub rows: Rows, _p3: [u8; 0x170a - 0x14d8 - std::mem::size_of::<Rows>()], pub kind: u8,
    _p4: [u8; 0x18f8 - 0x170b], pub shares: Shares, _p5: [u8; 0x4648 - 0x1938], pub books: Books,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Context, height) == 0x28 && offset_of!(Context, time) == 0x60 && offset_of!(StateA, ledger) == 0x80);
    assert!(offset_of!(StateA, rows) == 0x968 && offset_of!(StateA, sink) == 0xb9b && offset_of!(StateA, shares) == 0xd88 && offset_of!(StateA, books) == 0x3ad8);
    assert!(offset_of!(StateB, rows) == 0x14d8 && offset_of!(StateB, kind) == 0x170a && offset_of!(StateB, shares) == 0x18f8 && offset_of!(StateB, books) == 0x4648);
};

#[inline(never)]
fn other_hash(kind: u8, a: u64) -> [u64; 4] { event_hash(kind, a, a, a) }
#[inline(never)]
pub fn keep() { black_box(other_hash as fn(u8, u64) -> [u64; 4]); }
