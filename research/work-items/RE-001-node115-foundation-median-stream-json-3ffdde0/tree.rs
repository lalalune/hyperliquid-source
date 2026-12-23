
/// A second consumer of the tree. It keeps the iterator step out of line, and so lets the tree drop inline.
#[cfg(not(feature = "alone"))]
#[no_mangle]
#[inline(never)]
pub fn tree_rows(m: std::collections::BTreeMap<u8, [u64; 5]>) -> Vec<(u8, [u64; 5])> { m.into_iter().collect() }
