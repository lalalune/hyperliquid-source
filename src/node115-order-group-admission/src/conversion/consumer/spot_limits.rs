//! #115 0x5af1d65..0x5af1db4. Capacity and decimals use the base token.
use super::super::{spot::Bounds, AdmissionError};
use super::SpotMetadata;
use std::collections::{BTreeMap, VecDeque};

pub enum Capacities {
    /// Entries sorted by unique token in logical order.
    Ring(VecDeque<(u64, u64)>),
    Tree(BTreeMap<u64, u64>),
}

impl Capacities {
    /// 0x4dc0590 returns the value address, including for a stored zero.
    pub fn get(&self, token: u64) -> Option<&u64> {
        match self {
            Self::Tree(rows) => rows.get(&token),
            Self::Ring(rows) => rows
                .binary_search_by_key(&token, |row| row.0)
                .ok()
                .and_then(|index| rows.get(index))
                .map(|row| &row.1),
        }
    }
}

impl SpotMetadata<'_> {
    /// 0x3c4b1a0. The caller ignores the low product on overflow.
    /// Invalid metadata takes a cold exit before that multiplication.
    pub fn checked_amount(&self, token: u64, lots: u64) -> Result<Option<u64>, AdmissionError> {
        let &[lo, hi] = self
            .decimals
            .get(token as usize)
            .ok_or(AdmissionError::Spot(Bounds::Token))?;
        let factor = hi
            .checked_sub(lo)
            .and_then(|digits| 10u64.checked_pow(digits.into()))
            .ok_or(AdmissionError::InvalidDecimals)?;
        Ok(lots.checked_mul(factor))
    }
}

pub struct SpotLimits<'a> {
    pub metadata: &'a SpotMetadata<'a>,
    pub capacities: &'a Capacities,
}
