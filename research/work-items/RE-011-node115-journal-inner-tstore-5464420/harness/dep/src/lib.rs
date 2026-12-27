#![forbid(unsafe_code)]
use std::cell::Cell;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct Address(pub [u8; 20]);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct U256(pub [u64; 4]);

#[derive(Debug, PartialEq)]
#[repr(u8)]
pub enum JournalEntry {
    Other([u64; 10]),
    TransientStorageChange {
        address: Address,
        key: U256,
        had_value: U256,
    } = 10,
}

// Instantiate RawVec<JournalEntry>::grow_one in the upstream crate.
pub fn push(j: &mut Vec<JournalEntry>, e: JournalEntry) {
    j.push(e)
}

// Only the status byte is read by tstore. The slow helper models publication.
pub struct GlobalSeed {
    pub seeds: [u64; 6],
    pub status: AtomicU8,
}
pub static GLOBAL_SEED_STORAGE: GlobalSeed = GlobalSeed {
    seeds: [1; 6],
    status: AtomicU8::new(0),
};
#[cold]
#[inline(never)]
pub fn init_slow() {
    GLOBAL_SEED_STORAGE.status.store(2, Ordering::Release)
}

thread_local! {
    static PER_HASHER_NONDETERMINISM: Cell<u64> = const { Cell::new(0) };
}

#[inline(always)]
fn fold(x: u64, y: u64) -> u64 {
    let m = (x as u128).wrapping_mul(y as u128);
    (m as u64) ^ ((m >> 64) as u64)
}

// Adapted from foldhash 0.2.0. See README for attribution and license.
// A separate crate lets ThinLTO import the thread-local seed computation.
pub fn gen_seed() -> u64 {
    let mut state = 0u64;
    state = std::ptr::addr_of!(state) as u64;
    PER_HASHER_NONDETERMINISM.with(|v| {
        state = fold(state, v.get() ^ 0x13198a2e03707344);
        v.set(state);
    });
    fold(state, 0xa4093822299f31d0)
}
