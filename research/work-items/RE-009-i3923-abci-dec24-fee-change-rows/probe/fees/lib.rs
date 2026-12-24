//! Row types of the fee change collection. Sizes are observed, names are ours.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct User(pub [u8; 20]);

/// 0x98 bytes, no drop glue.
pub struct Change(pub [u64; 19]);

/// Instantiate the vector growth upstream: #115 reaches it through the GOT.
pub fn push(v: &mut Vec<(User, Vec<Change>)>, row: (User, Vec<Change>)) {
    v.push(row)
}
