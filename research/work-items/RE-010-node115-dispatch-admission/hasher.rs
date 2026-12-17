use std::hash::{BuildHasher, DefaultHasher, Hasher, RandomState};
#[inline(never)]
fn hash_address(s: &RandomState, user: &[u8; 20]) -> u64 {
    let mut h = s.build_hasher();
    write(&mut h, user);
    h.finish()
}
pub fn resolve(s: &RandomState, user: &[u8; 20]) -> u64 {
    hash_address(s, user)
}
#[inline(never)]
fn write(h: &mut DefaultHasher, b: &[u8]) {
    h.write(b)
}
pub fn hash_slice(s: &RandomState, user: &[u8; 16]) -> u64 {
    let mut h = s.build_hasher();
    write(&mut h, user);
    h.finish()
}
