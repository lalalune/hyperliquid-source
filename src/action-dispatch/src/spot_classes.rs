//! Spot classification used by the second admission check on node #115.
//! The token and pair helpers return three distinct bytes. The admission
//! branch at 0x2c207b1 treats both nonzero results identically.
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TokenClass {
    Unclassified = 0,
    Classified = 1,
    Indexed = 2,
}

impl TokenClass {
    pub fn is_classified(self) -> bool {
        self != Self::Unclassified
    }
}

/// 0x3c07600. A set hit suppresses both table lookups. A token whose
/// mapped index has no corresponding record still contributes class 1.
#[inline]
pub fn token_class(
    token: usize,
    fixed: &BTreeSet<usize>,
    mapped_index: impl FnOnce(&usize) -> Option<usize>,
    has_record: impl FnOnce(&usize) -> bool,
) -> TokenClass {
    if fixed.contains(&token) {
        return TokenClass::Classified;
    }
    if let Some(index) = mapped_index(&token) {
        if has_record(&index) {
            return TokenClass::Indexed;
        }
        return TokenClass::Classified;
    }
    TokenClass::Unclassified
}

/// 0x3c49e70. The caller supplies a valid internal pair index. Only the
/// first token of the 32-byte pair record reaches the classifier.
#[inline]
pub fn pair_class(
    pairs: &[[usize; 4]],
    index: usize,
    classify: impl FnOnce(usize) -> TokenClass,
) -> TokenClass {
    classify(pairs[index][0])
}
