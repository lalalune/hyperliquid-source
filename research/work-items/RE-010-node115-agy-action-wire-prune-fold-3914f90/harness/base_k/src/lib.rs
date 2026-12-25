#![forbid(unsafe_code)]

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Ord, PartialOrd, Hash, Debug)]
pub struct Key(pub [u8; 20]);

#[inline(never)]
pub fn push_key_peer(v: &mut Vec<Key>, k: Key) {
    v.push(k);
}
