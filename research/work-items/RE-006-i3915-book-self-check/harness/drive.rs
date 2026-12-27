//! MIT. Stand-in for the rayon run over the index (0x5b5bde0, 0x5b5bc90).
use crate::slots::Bucket;
#[inline(never)]
pub fn drive<F: Fn((&u64, &usize)) + Sync>(b: &[Bucket], f: &F) {
    for e in b {
        f((&e.key, &e.value))
    }
}
