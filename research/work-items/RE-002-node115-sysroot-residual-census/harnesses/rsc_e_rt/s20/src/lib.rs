//! Single caller of Vec<[u8;20]>::from_iter(Cloned<btree_set::Difference<[u8;20]>>).
#![forbid(unsafe_code)]
use std::collections::BTreeSet;
pub fn diff(a: &BTreeSet<[u8; 20]>, b: &BTreeSet<[u8; 20]>) -> BTreeSet<[u8; 20]> { a.difference(b).cloned().collect() }
