#![forbid(unsafe_code)]
use std::{collections::BTreeSet, hint::black_box};
// Out-of-line call boundary only. No live address list.
#[inline(never)]
pub fn chain(mode: u8) -> &'static BTreeSet<[u8; 20]> {
    static SET: BTreeSet<[u8; 20]> = BTreeSet::new();
    black_box(mode);
    &SET
}
