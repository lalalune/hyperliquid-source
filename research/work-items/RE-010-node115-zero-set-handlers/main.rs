// RE-010 #3924. Model of the twin action handlers at 0x532eb50 and 0x532fb80 (105 B each). Both are
// reached from the two action dispatchers at 0x4d90ba0 and 0x4d90d40 with the action payload in rsi, and
// neither reads it. Each returns Ok(variant 1 of a two-variant result enum) holding a BTreeSet<u64> with
// the single element 0. The names are a model; the evidence is the layout, the calls and the stored values:
// tag 0x1a2 is the Ok niche of the u16-tagged error, the widened u64 variant tag 1 sits at +8, and the
// set (root, height, length) is copied to +0x10..+0x28 after BTreeMap<u64, ()>::insert(&mut map, 0).
#![allow(dead_code)]
use std::collections::BTreeSet;
use std::hint::black_box;

#[repr(u16)]
pub enum ActionError {
    Other([u128; 6]),
    Text(String) = 0x10,
    Last = 0x1a1,
}

/// Variant 0 carries nothing (one dispatcher arm stores only the tag); variant 1 carries a set
/// (another dispatcher arm stores tag 1 with an empty set).
pub enum Scope {
    Empty,
    Set(BTreeSet<u64>),
}

pub struct Payload(pub [u64; 4]);

pub fn zero_set_handler(_payload: &Payload) -> Result<Scope, ActionError> {
    let mut set = BTreeSet::new();
    set.insert(0);
    Ok(Scope::Set(set))
}

fn main() {
    black_box(zero_set_handler as *const ());
}
