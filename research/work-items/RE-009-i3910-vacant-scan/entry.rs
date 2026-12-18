// Entry::or_insert_with specialization. Static library only.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::{
    collections::btree_map::Entry,
    sync::{Arc, LazyLock},
    time::Instant,
};
mod rule;
use rule::*;
#[repr(C)]
pub struct Db {
    prefix: Vec<u8>,
    db: Arc<rocksdb::DB>,
    mode: Mode,
}
#[cfg(account)]
type Key = [u8; 20];
#[cfg(contract)]
type Key = [u8; 32];
#[cfg(slot)]
#[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq)]
pub struct Key {
    address: [u8; 20],
    slot: alloy_primitives::U256,
}

// Only the force and cell size are modeled. The initializer isn't known.
static CONFIG: LazyLock<[u64; 3]> = LazyLock::new(|| [0; 3]);

#[inline(never)]
pub fn key(t: &Db, k: Key) -> Vec<u8> {
    let prefix = t.prefix.clone();
    #[cfg(not(slot))]
    let suffix = k.to_vec();
    #[cfg(all(slot, inline_slot))]
    let suffix = {
        let mut bytes = [0; 52];
        bytes[..20].copy_from_slice(&k.address);
        for (chunk, limb) in bytes[20..]
            .chunks_exact_mut(8)
            .zip(k.slot.as_limbs().iter().rev())
        {
            chunk.copy_from_slice(&limb.to_be_bytes());
        }
        bytes.to_vec()
    };
    #[cfg(all(slot, not(inline_slot)))]
    let suffix = k.bytes();
    [prefix, suffix].concat()
}

#[inline(always)]
fn seek_key(t: &Db, k: &Key) -> Vec<u8> {
    [key(t, *k), Vec::new()].concat()
}

#[inline(always)]
fn scan(t: &Db, k: &Key) -> Progress {
    let start = Instant::now();
    let mut iter = t.db.raw_iterator();
    let seek = seek_key(t, k);
    iter.seek(seek);
    let prefix = key(t, *k);
    let mut state = Scan::new(t.mode);
    while iter.valid() {
        let Some(bytes) = iter.key() else { break };
        let Some(rest) = bytes.strip_prefix(prefix.as_slice()) else {
            break;
        };
        if let Some(done) = state.observe(rest) {
            return done;
        }
        iter.next();
    }
    if state.slow_sample() {
        LazyLock::force(&CONFIG);
        let _ = start.elapsed();
    }
    state.finish()
}
#[no_mangle]
pub fn lookup<'a>(e: Entry<'a, Key, Progress>, t: &Db, k: &Key) -> &'a mut Progress {
    e.or_insert_with(|| scan(t, k))
}

#[cfg(all(slot, not(inline_slot)))]
impl Key {
    fn bytes(&self) -> Vec<u8> {
        let slot = self.slot.to_be_bytes::<32>();
        let mut bytes = [0u8; 52];
        bytes[..20].copy_from_slice(self.address.as_slice());
        bytes[20..].copy_from_slice(&slot);
        bytes.to_vec()
    }
}
