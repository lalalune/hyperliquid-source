//! Stand-in for the recursive listing (0x1501f40): only its boundary matters.
use std::collections::BTreeSet;
#[inline(never)]
#[track_caller]
pub fn find(path: &str) -> BTreeSet<String> {
    std::hint::black_box((path, std::panic::Location::caller()));
    std::hint::black_box(BTreeSet::new())
}
