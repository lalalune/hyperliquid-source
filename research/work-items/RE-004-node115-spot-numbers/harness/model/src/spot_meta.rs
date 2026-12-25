//! Spot pairs, spot tokens and the number under which a pair is addressed.
use crate::err::L1Error;
use crate::outcomes::{OutcomeSide, Outcomes, TokenClass};

/// Pair row (0x20 bytes): the base and the quote token come first.
#[repr(C)]
pub struct Pair { pub tokens: [usize; 2], pub words: [u64; 2] }
/// Token row (0x158 bytes); +0x50 lists the pairs that trade the token.
#[repr(C)]
pub struct Token { pub words: [u64; 10], pub pairs: Vec<usize>, pub rest: [u64; 30] }
const _: [(); 0x158] = [(); std::mem::size_of::<Token>()];
#[repr(C)]
pub struct SpotMeta { pub pairs: Vec<Pair>, pub tokens: Vec<Token>, pub words: [u64; 3], pub outcomes: Outcomes }
const _: [(); 0x48] = [(); std::mem::offset_of!(SpotMeta, outcomes)];

/// Pair numbers from here on name one side of an outcome: base + 10 * outcome + side.
pub const OUTCOME_BASE: usize = 100_000_000;

/// The pair of a token that is traded in exactly one pair. A trait, so that rustc leaves the call to LLVM's inliner.
pub trait Listing { fn only_pair(token: &Token) -> Option<usize>; }
pub struct Pairs;
impl Listing for Pairs {
    fn only_pair(token: &Token) -> Option<usize> {
        match token.pairs.as_slice() { [pair] => Some(*pair), _ => None }
    }
}

impl SpotMeta {
    pub fn token(&self, token: usize) -> &Token { self.tokens.get(token).unwrap() }

    /// The pair that trades one side of an outcome.
    fn outcome_pair<L: Listing>(&self, outcome: usize, side: OutcomeSide) -> Option<usize> {
        if !self.outcomes.rows.contains_key(&outcome) {
            drop(L1Error::UnknownOutcome);
            return None;
        }
        let row = self.outcomes.row(outcome)?;
        let pair = L::only_pair(self.token(row.side(side).token))?;
        Some(pair)
    }
}

/// Pair index of a pair number: an ordinary pair keeps its index, unless its base token belongs to an outcome.
#[inline(never)]
pub fn pair_of_number<L: Listing>(number: usize, meta: &SpotMeta) -> Option<usize> {
    if number < OUTCOME_BASE {
        let outcomes = &meta.outcomes;
        let pair = meta.pairs.get(number)?;
        return (outcomes.class_token(pair.tokens[0]) == TokenClass::Plain).then_some(number);
    }
    let rest = number - OUTCOME_BASE;
    let side = match rest % 10 { 0 => OutcomeSide::Yes, 1 => OutcomeSide::No, _ => return None };
    meta.outcome_pair::<L>(rest / 10, side)
}
