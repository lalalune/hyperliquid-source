//! Linked L1 hash of a serialized state, read from node #115 0x457cf60. MIT. Compiled only, never run.
//! Names of types and functions are inferred; the log text is the node's.
use std::hint::black_box;
use std::time::Instant;

use digest::{Hash, blake3, update_all};

#[global_allocator]
static ALLOCATOR: allocator::Jemalloc = allocator::Jemalloc;

/// `L1Hash::fmt` 0x4545400, compared in RE-009-node115-storage-abci-debug-byte-matches.
#[derive(Clone, Copy, Debug)]
pub struct L1Hash(Hash);

/// Stands for the blocking helper 0x452aab0.
#[inline(never)]
fn blocking<R>(work: impl FnOnce() -> R) -> R {
    black_box(());
    work()
}

pub fn l1_hash(state: &[u8], app_hash: &Hash, height: u64) -> L1Hash {
    blocking(#[inline(never)] || {
        let start = Instant::now();
        let parts = [blake3(state), *app_hash];
        let mut hasher = ::blake3::Hasher::new();
        update_all(&mut hasher, &parts);
        let hash = L1Hash(Hash(hasher.finalize().into()));
        let elapsed = base::elapsed(start);
        base::warn!([height, elapsed], "computed l1 hash: {:?}\n{:?}", hash, parts);
        hash
    })
}

fn main() {
    let f = black_box(l1_hash as fn(&[u8], &Hash, u64) -> L1Hash);
    black_box(f(black_box(&[]), black_box(&Hash([0; 32])), black_box(1)));
}
