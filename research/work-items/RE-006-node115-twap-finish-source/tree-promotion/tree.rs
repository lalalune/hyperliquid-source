use std::collections::{BTreeMap, VecDeque};

#[repr(C, align(8))]
pub struct Order(pub [u8; 34], pub bool, pub [u8; 69]);

pub fn collect(q: VecDeque<(u64, Order)>) -> BTreeMap<u64, Order> {
    q.into_iter().collect()
}
