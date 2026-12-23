//! Third crate copy: L1Map<Round, CValidatorStakes> read through state_map_b in a crate of its own.
use alt_state_decode::*;
use serde::Deserialize;
use state_map_b::L1Map;
use std::collections::BTreeSet;

fn use_it<'a, T: Deserialize<'a>>(b: &'a [u8]) { let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b)); }

/// A second consumer of the validator set (see shared finding on BTreeMap drop inlining).
#[inline(never)]
pub fn validators_of(s: BTreeSet<CValidator>) -> Vec<CValidator> { s.into_iter().collect() }

#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    use_it::<L1Map<Round, CValidatorStakes>>(b);
    let _ = std::hint::black_box(validators_of(std::hint::black_box(BTreeSet::new())));
}
