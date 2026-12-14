use foldhash::fast::FoldHasher;
use std::hash::Hash;

#[inline(never)]
pub fn array_hashers() -> (fn(&[u64; 4], &mut FoldHasher<'static>),
                           fn(&[u8; 20], &mut FoldHasher<'static>),
                           fn(&[u8; 32], &mut FoldHasher<'static>)) {
    (<[u64; 4] as Hash>::hash, <[u8; 20] as Hash>::hash, <[u8; 32] as Hash>::hash)
}
