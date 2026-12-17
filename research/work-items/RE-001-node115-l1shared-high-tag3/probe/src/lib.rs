//! Independent slice-based reference for checking the ordered set.
//! Building this in the upstream crate also shares the stable sort instance.
pub fn from_slice(keys: &[[u8; 20]]) -> std::collections::BTreeSet<[u8; 20]> {
    keys.iter().copied().collect()
}
