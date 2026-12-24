//! Row types of the filtered collection. Sizes and drop glue are observed, names are ours.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct User(pub [u8; 20]);

/// 0x90 bytes with one owned allocation.
#[repr(C)]
pub struct Detail(pub [u64; 4], pub Vec<u8>, pub [u64; 11]);

/// 0x70 bytes. The vector capacity is the niche that marks an absent projection.
#[repr(C)]
pub struct Data(pub Vec<Detail>, pub [u64; 11]);

#[repr(C)]
pub struct Row(pub User, pub Data);

/// Instantiate the vector growth upstream: #115 reaches it through the GOT.
pub fn push(v: &mut Vec<Row>, row: Row) {
    v.push(row)
}
