use std::collections::BTreeSet;
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Key([u8; 20]);
type Set = BTreeSet<Key>;
#[repr(C)]
pub struct Threshold {
    allowed: Set,
    minimum: usize,
}
#[unsafe(no_mangle)]
pub fn quorum(_rule: &u64, threshold: &Threshold, votes: &Set) -> bool {
    votes
        .iter()
        .copied()
        .filter(|v| threshold.allowed.contains(v))
        .count()
        >= threshold.minimum
}
fn main() {
    std::hint::black_box(quorum as *const ());
}
