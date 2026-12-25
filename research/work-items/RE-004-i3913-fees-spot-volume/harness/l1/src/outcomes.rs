//! Tokens of outcomes.
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::mem::offset_of;

type ByToken = IndexMap<usize, usize>;
type ByIndex = IndexMap<usize, [u128; 9]>;

#[repr(C)]
pub struct Outcomes {
    by_token: ByToken,
    gap: [u64; 9],
    by_index: ByIndex,
    gap2: [u64; 19],
    pub rate: f64,
    gap3: [u64; 8],
    fixed: BTreeSet<usize>,
}

const _: () = assert!(offset_of!(Outcomes, by_index) == 0x90 && offset_of!(Outcomes, rate) == 0x170 && offset_of!(Outcomes, fixed) == 0x1b8);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TokenClass {
    Plain,
    Outcome,
    Fixed,
}

impl Outcomes {
    #[inline]
    pub fn class(&self, token: usize) -> TokenClass {
        if self.fixed.contains(&token) {
            return TokenClass::Fixed;
        }
        let Some(index) = self.by_token.get(&token).copied() else { return TokenClass::Plain };
        let _ = self.by_index.get(&index).is_some();
        TokenClass::Outcome
    }
}

/// Second users of the maps, a build condition.
pub fn remove(o: &mut Outcomes, token: usize) -> bool {
    o.by_token.swap_remove(&token).is_some() | o.by_index.swap_remove(&token).is_some()
}
