//! Records of part 16 of the vendored-crates list, built from the recovered types of this crate.
use super::*;
use crate::exch::{SeqMap, SettledOutcomeSpec, SettledQuestionSpec};
use std::collections::VecDeque;

#[derive(De)] pub struct SettledOutcomeHistory {
    pub sots: SeqMap<u64, SettledOutcomeSpec>, pub sotq: SeqMap<u64, u64>, pub sqts: SeqMap<u64, SettledQuestionSpec>,
    pub sqp: VecDeque<u64>, pub sqpq: VecDeque<u64>,
}

/// Words whose fields these readers do not show. Only their size is modelled.
pub struct Pad<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for Pad<N> { fn default() -> Self { Pad([0; N]) } }
/// The token parameters with 48 more bytes, as the entries of the #115 map at 0x3fc3510 are.
#[derive(De)] pub struct WideTokenParams {
    #[serde(default)] pub p: Option<UsdcPx>, #[serde(default)] pub P: Option<UsdcPx>, #[serde(default)] pub c: Option<UsdcNtl>,
    #[serde(skip)] pub extra: Pad<6>,
}
fn both<'a, T: Deserialize<'a>>(b: &'a [u8]) { use_it::<T>(b); use_it::<Option<T>>(b); }
pub fn run(b: &[u8]) {
    both::<SettledOutcomeHistory>(b);
    use_it::<SeqMap<exch::BoleToken, WideTokenParams>>(b);
}
