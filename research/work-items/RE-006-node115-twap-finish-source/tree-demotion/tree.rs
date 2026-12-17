use std::collections::BTreeMap;
#[repr(C, align(8))]
pub struct Order(pub [u8; 34], pub bool, pub [u8; 69]);
pub fn collect(q: BTreeMap<u64, Order>) -> Vec<(u64, Order)> {
    q.into_iter().collect()
}
