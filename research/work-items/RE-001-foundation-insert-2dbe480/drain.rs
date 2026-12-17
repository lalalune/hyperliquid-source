// MIT. Keep both ends of the consuming iterator in use in each crate.
use std::{collections::btree_set::IntoIter, hint::black_box};
fn front(it: &mut IntoIter<u64>) -> Option<u64> { it.next() }
fn back(it: &mut IntoIter<u64>) -> Option<u64> { it.next_back() }
pub fn retain() {
    black_box(front as *const ());
    black_box(back as *const ());
}
