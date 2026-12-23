//! RE-008 #115, 0x2738a80. Standalone codegen unit for the second
//! predicate, with both key collections already deduplicated.
use std::collections::{btree_set, BTreeSet};
type Key = [u8; 20];

// Preserve the out-of-line iterator boundary at 0x2738b30.
#[inline(never)]
fn next_key<'a>(it: &mut btree_set::Iter<'a, Key>) -> Option<&'a Key> {
    it.next()
}

#[no_mangle]
pub fn member_count(q: &f64, members: &&BTreeSet<Key>, selected: &BTreeSet<Key>) -> bool {
    if *q == 0.0 {
        return true;
    }
    let mut n = 0u64;
    let mut it = selected.iter();
    while let Some(&key) = next_key(&mut it) {
        n += members.contains(&key) as u64;
    }
    (n as f64) > *q * members.len() as f64
}
