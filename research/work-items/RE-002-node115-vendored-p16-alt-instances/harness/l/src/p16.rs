//! Records of part 16 of the vendored-crates list, built from the recovered types of this crate.
use super::*;
use crate::exch::{SeqMap, SettledOutcomeSpec, SettledQuestionSpec};
use std::collections::VecDeque;

#[derive(De)] pub struct SettledOutcomeHistory {
    pub sots: SeqMap<u64, SettledOutcomeSpec>, pub sotq: SeqMap<u64, u64>, pub sqts: SeqMap<u64, SettledQuestionSpec>,
    pub sqp: VecDeque<u64>, pub sqpq: VecDeque<u64>,
}
fn both<'a, T: Deserialize<'a>>(b: &'a [u8]) { use_it::<T>(b); use_it::<Option<T>>(b); }
pub fn run(b: &[u8]) {
    both::<SettledOutcomeHistory>(b);
}
