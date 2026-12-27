// RE-010 #3924. The target's recorded panic Location is this path at 11:29.
// This independent helper models only the division and bounds check.
use crate::admission::{Dex, Error::NoDex as UnknownDex};

#[inline(always)]
pub fn dex(rows: &[Dex], index: usize) -> &Dex {
    let entry = rows.get(index / 10_000);
    // ok_or eagerly constructs the error dropped on the success path.
    // An invalid quotient reaches the target's Result unwrap failure.
    // No check here guesses the governed range of market identifiers.
    entry.ok_or(UnknownDex).unwrap()
}
