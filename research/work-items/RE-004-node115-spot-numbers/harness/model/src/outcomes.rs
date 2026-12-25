//! Outcome rows and the class of a spot token.
use indexmap::IndexMap;
use std::collections::BTreeSet;

/// One side of an outcome (0x20 bytes); only its spot token is read here.
#[repr(C)]
pub struct Side { pub words: [u64; 3], pub token: usize }
/// Outcome row (0x90 bytes).
#[repr(C)]
pub struct Outcome { pub sides: [Side; 2], pub words: [u64; 10] }
const _: [(); 0x90] = [(); std::mem::size_of::<Outcome>()];

#[derive(Clone, Copy)]
pub enum OutcomeSide { Yes, No }
impl Outcome {
    pub fn side(&self, side: OutcomeSide) -> &Side {
        match side { OutcomeSide::Yes => &self.sides[0], OutcomeSide::No => &self.sides[1] }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TokenClass { Plain, Fixed, Outcome }

#[repr(C)]
pub struct Outcomes {
    pub by_token: IndexMap<usize, usize>,
    pub words: [u64; 9],
    pub rows: IndexMap<usize, Outcome>,
    pub words2: [u64; 28],
    pub fixed: BTreeSet<usize>,
}
const _: [(); 0x90] = [(); std::mem::offset_of!(Outcomes, rows)];
const _: [(); 0x1b8] = [(); std::mem::offset_of!(Outcomes, fixed)];

impl Outcomes {
    /// Class of a token (0x3c07600 in the node, matched before in another packet; the body here is a sketch).
    #[inline(never)]
    pub fn class_token(&self, token: usize) -> TokenClass {
        if self.fixed.contains(&token) { return TokenClass::Fixed; }
        match self.by_token.get(&token) {
            None => TokenClass::Plain,
            Some(outcome) => if self.rows.get(outcome).is_some() { TokenClass::Fixed } else { TokenClass::Outcome },
        }
    }
    pub fn row(&self, outcome: usize) -> Option<&Outcome> { self.rows.get(&outcome) }
}
