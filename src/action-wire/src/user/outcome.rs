//! UserOutcome admission after the feature and vault checks in
//! 0x283b5b0, 0x567c830 and 0x567d220 on node #115.
use super::nested::UserOutcome;
use l1_shared::decimal_scaler::ScalerMode;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutcomeKey {
    Outcome(u64),
    Question(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutcomeFieldError<'a> {
    TooLong(&'a str),
    Amount(u16),
    Fractional,
    InvalidOutcome,
    InvalidQuestion,
}

impl OutcomeFieldError<'_> {
    pub fn tag(self) -> u16 {
        match self {
            Self::TooLong(_) => 344,
            Self::Amount(tag) => tag,
            Self::Fractional => 340,
            Self::InvalidOutcome => 252,
            Self::InvalidQuestion => 253,
        }
    }
}

impl<'a> UserOutcome<'a> {
    /// Check the wire fields before the first balance or quote operation.
    /// The caller supplies the decimal conversion and ID map membership.
    /// The first conversion permits zero. Token-specific checks follow later.
    pub fn check_fields(
        self,
        convert: impl FnOnce(&'a str, ScalerMode, u8) -> Result<u64, u16>,
        mut exists: impl FnMut(OutcomeKey) -> bool,
    ) -> Result<(), OutcomeFieldError<'a>> {
        use OutcomeFieldError::*;
        use OutcomeKey::*;
        let amount = match self {
            Self::MergeOutcome { amount, .. } | Self::MergeQuestion { amount, .. } => amount,
            Self::SplitOutcome { amount, .. } | Self::NegateOutcome { amount, .. } => Some(amount),
        };
        if let Some(text) = amount {
            if text.len() > 100 {
                return Err(TooLong(text));
            }
            let units = convert(text, ScalerMode::Exact, 5).map_err(Amount)?;
            if !units.is_multiple_of(100_000) {
                return Err(Fractional);
            }
        }
        let mut require = |key| {
            if exists(key) {
                Ok(())
            } else {
                // Both native misses write only the discriminant. The ID
                // at result+8 is initialized exclusively on success.
                Err(match key {
                    Outcome(_) => InvalidOutcome,
                    Question(_) => InvalidQuestion,
                })
            }
        };
        match self {
            Self::SplitOutcome { outcome, .. } | Self::MergeOutcome { outcome, .. } => {
                require(Outcome(outcome))
            }
            Self::MergeQuestion { question, .. } => require(Question(question)),
            Self::NegateOutcome {
                question, outcome, ..
            } => {
                require(Question(question))?;
                require(Outcome(outcome))
            }
        }
    }
}
