//! Consensus state rows. Adapted from MIT RE-008-node115-heartbeat-order/src/lib.rs.

pub type Key = [u8; 20];
#[cfg(flat)]
pub type Class = [u64; 7];
#[cfg(not(flat))]
#[repr(C)]
pub struct Class(pub Option<f64>, pub Option<[u64; 3]>, pub f64);
pub type Row = (Key, Class);

#[inline]
pub fn order_by_key(rows: &mut [Row]) {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
}

#[inline(never)]
pub fn ordered_tree(mut rows: Vec<Row>) -> std::collections::BTreeMap<Key, Class> {
    order_by_key(&mut rows);
    rows.into_iter().collect()
}
