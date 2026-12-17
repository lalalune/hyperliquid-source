use foldhash::fast::FoldHasher;
use std::hash::Hash;

#[no_mangle]
pub fn hash_array(key: &[u8; 32], state: &mut FoldHasher<'_>) {
    key.hash(state);
}
