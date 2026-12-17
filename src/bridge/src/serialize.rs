//! Bridge2 state emission order in the three #115 MessagePack specializations.
use crate::state::{BRIDGE2_ALL_15_FIELD_NAMES as NAMES, BRIDGE2_SERIALIZED_FIELD_COUNT};

/// Schema order of the 15 Bridge2 fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateField {
    EthIdToDepositVotes,
    FinishedDepositsData,
    Dvp,
    Dvpd,
    Dvs,
    Lfd,
    WithdrawalSignatures,
    WithdrawalFinalizedVotes,
    FinishedWithdrawalToTime,
    ValidatorSetSignatures,
    ValidatorSetFinalizedVotes,
    Balance,
    LastPrunedDepositBlockNumber,
    Oaw,
    Role,
}

impl StateField {
    pub fn name(self) -> &'static str {
        NAMES[self as usize]
    }
}

/// A sink for the three observed Bridge2 state serializers. The first five
/// values have separate key calls. Each remaining call handles an entire field.
pub trait StateWriter {
    type State;
    type Marker;
    type WriteError;
    type Error: From<Self::WriteError>;
    fn named(&self) -> bool;
    fn map(&mut self, count: u32) -> Result<Self::Marker, Self::WriteError>;
    fn array(&mut self, count: u32) -> Result<Self::Marker, Self::WriteError>;
    fn key(&mut self, name: &'static str) -> Result<(), Self::WriteError>;
    fn value(&mut self, state: &Self::State, field: StateField) -> Result<(), Self::Error>;
}

#[inline]
fn keyed<W: StateWriter>(w: &mut W, field: StateField, s: &W::State) -> Result<(), W::Error> {
    // The inline keys compare the mode byte with one, unlike the header test.
    if w.named() as u8 == 1 {
        w.key(field.name())?;
    }
    w.value(s, field)
}

#[inline(always)]
pub fn serialize_state<W: StateWriter>(s: &W::State, w: &mut W) -> Result<(), W::Error> {
    use StateField::*;
    let count = BRIDGE2_SERIALIZED_FIELD_COUNT as u32;
    if w.named() {
        w.map(count)?;
    } else {
        w.array(count)?;
    }
    keyed(w, EthIdToDepositVotes, s)?;
    keyed(w, FinishedDepositsData, s)?;
    keyed(w, Dvp, s)?;
    keyed(w, Dvpd, s)?;
    keyed(w, Dvs, s)?;
    w.value(s, Lfd)?;
    w.value(s, WithdrawalSignatures)?;
    w.value(s, WithdrawalFinalizedVotes)?;
    w.value(s, FinishedWithdrawalToTime)?;
    w.value(s, ValidatorSetSignatures)?;
    w.value(s, ValidatorSetFinalizedVotes)?;
    w.value(s, Balance)?;
    w.value(s, LastPrunedDepositBlockNumber)?;
    w.value(s, Oaw)?;
    w.value(s, Role)?;
    Ok(())
}
