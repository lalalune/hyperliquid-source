//! Node #115 Question Settlement Triplet (`0x55d46f0`, `0x55d5540`, `0x2c5be90`).
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! All three `3,658`-byte (`810`-instruction) FDEs are monomorphizations of the
//! same question-settlement routine over the three exchange auxiliary / outcome
//! settlement instantiations (`settle_outcome` callees `0x55d4420`, `0x55d4150`,
//! and `0x2c5bac0`), invoked from `0x55d3e67`, `0x55d1d07`, and `0x2c5b7d7`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use node115_base::l1_map::L1Map;

/// Half-open `.eh_frame` FDE range of Copy A (`3,658 B`, `810` decoded insns).
pub const QUESTION_SETTLEMENT_COPY_A_RANGE: (u64, u64) = (0x55d46f0, 0x55d553a);
/// Half-open `.eh_frame` FDE range of Copy B (`3,658 B`, `810` decoded insns).
pub const QUESTION_SETTLEMENT_COPY_B_RANGE: (u64, u64) = (0x55d5540, 0x55d638a);
/// Half-open `.eh_frame` FDE range of Copy C (`3,658 B`, `810` decoded insns).
pub const QUESTION_SETTLEMENT_COPY_C_RANGE: (u64, u64) = (0x2c5be90, 0x2c5ccda);

/// Exact byte length of each triplet FDE.
pub const QUESTION_SETTLEMENT_FDE_SIZE: usize = 3_658;

/// Per-copy `settle_outcome` callees (`A`, `B`, `C`).
pub const QUESTION_SETTLEMENT_SETTLE_OUTCOME_CALLEES: [u64; 3] = [0x55d4420, 0x55d4150, 0x2c5bac0];

/// Call sites in the three enclosing action handlers (`A`, `B`, `C`).
pub const QUESTION_SETTLEMENT_CALL_SITES: [u64; 3] = [0x55d3e67, 0x55d1d07, 0x2c5b7d7];

/// Byte offset of `questions: IndexMap<u64, Question>` inside the exchange argument (`rsi`).
pub const QUESTION_SETTLEMENT_QUESTIONS_MAP_OFFSET: usize = 0x1b0;
/// Byte stride of each `IndexMap` bucket (`0x78` = 120 B).
pub const QUESTION_SETTLEMENT_BUCKET_STRIDE: usize = 0x78;
/// Byte offset of the `u64` question key within each `IndexMap` bucket.
pub const QUESTION_SETTLEMENT_BUCKET_KEY_OFFSET: usize = 0x70;
/// Byte offset of `remaining_outcomes: BTreeSet<u64>` within each question bucket.
pub const QUESTION_SETTLEMENT_REMAINING_OUTCOMES_OFFSET: usize = 0x38;

/// Success return tag written to `out[0..2]` (`Ok(())`).
pub const QUESTION_SETTLEMENT_OK_TAG: u16 = 0x1a2;
/// Static-string error return tag written to `out[0..2]`.
pub const QUESTION_SETTLEMENT_TEXT_ERR_TAG: u16 = 0x191;
/// Missing-question error return tag written to `out[0..2]`.
pub const QUESTION_SETTLEMENT_MISSING_QUESTION_TAG: u16 = 0x193;
/// Missing-question subcode byte written to `out[2]`.
pub const QUESTION_SETTLEMENT_MISSING_QUESTION_SUBCODE: u8 = 0x08;
/// Total size of the `sret` `Result<(), Error>` output buffer in bytes (`0x70`).
pub const QUESTION_SETTLEMENT_OUT_SIZE: usize = 112;

/// Panic location anchor for `IndexMap::get` bounds check (`0x6493b30`).
pub const QUESTION_SETTLEMENT_INDEXMAP_PANIC_LOC: (&str, u32, u32) = (
    "/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs",
    762,
    26,
);

/// `.rodata` error text when an outcome is absent from `question.remaining_outcomes` (`0x23` B).
pub const ERR_INVALID_OUTCOME: &str = "invalid question settlement outcome";
/// `.rodata` error text when more than one outcome settles to `1.0` (`0x24` B).
pub const ERR_INVALID_FRACTION: &str = "invalid question settlement fraction";
/// `.rodata` error text when any fraction is neither `0.0` nor `1.0` (`0x33` B).
pub const ERR_NOT_ZERO_OR_ONE: &str = "question outcomes must be settled to exactly 0 or 1";
/// `.rodata` error text when no outcome settles to `1.0` (`0x26` B).
pub const ERR_MISSING_WINNER: &str = "question settlement must have a winner";
/// `.rodata` error text when `losers.len() + 1 != remaining_outcomes.len()` (`0x37` B).
pub const ERR_INCOMPLETE_OUTCOMES: &str = "question settlement must include all remaining outcomes";

/// Identifies one of the three `#115` monomorphized question-settlement copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuestionSettlementCopy {
    /// Copy A (`0x55d46f0..0x55d553a`), calling `settle_outcome` at `0x55d4420`.
    CopyA,
    /// Copy B (`0x55d5540..0x55d638a`), calling `settle_outcome` at `0x55d4150`.
    CopyB,
    /// Copy C (`0x2c5be90..0x2c5ccda`), calling `settle_outcome` at `0x2c5bac0`.
    CopyC,
}

impl QuestionSettlementCopy {
    /// Half-open `.eh_frame` FDE range `[start, end)` for this copy.
    #[must_use]
    pub const fn fde_range(self) -> (u64, u64) {
        match self {
            Self::CopyA => QUESTION_SETTLEMENT_COPY_A_RANGE,
            Self::CopyB => QUESTION_SETTLEMENT_COPY_B_RANGE,
            Self::CopyC => QUESTION_SETTLEMENT_COPY_C_RANGE,
        }
    }

    /// Entry VA for this copy.
    #[must_use]
    pub const fn entry_va(self) -> u64 {
        self.fde_range().0
    }

    /// Per-copy `settle_outcome` callee VA invoked at `+0xb07`.
    #[must_use]
    pub const fn settle_outcome_callee(self) -> u64 {
        match self {
            Self::CopyA => QUESTION_SETTLEMENT_SETTLE_OUTCOME_CALLEES[0],
            Self::CopyB => QUESTION_SETTLEMENT_SETTLE_OUTCOME_CALLEES[1],
            Self::CopyC => QUESTION_SETTLEMENT_SETTLE_OUTCOME_CALLEES[2],
        }
    }

    /// Caller `call` instruction VA invoking this copy.
    #[must_use]
    pub const fn call_site(self) -> u64 {
        match self {
            Self::CopyA => QUESTION_SETTLEMENT_CALL_SITES[0],
            Self::CopyB => QUESTION_SETTLEMENT_CALL_SITES[1],
            Self::CopyC => QUESTION_SETTLEMENT_CALL_SITES[2],
        }
    }
}

/// Minimal question record state read by the `#115` question-settlement triplet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuestionRecord {
    /// Set of remaining unsettled outcomes (`BTreeSet<u64>` at bucket `+0x38..+0x50`).
    pub remaining_outcomes: BTreeSet<u64>,
}

/// Ordered question table modelling `exchange + 0x1b0` (`IndexMap<u64, QuestionRecord>`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuestionMap {
    entries: Vec<(u64, QuestionRecord)>,
}

impl QuestionMap {
    /// Creates an empty question table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces a question record while preserving insertion order.
    pub fn insert(&mut self, question_id: u64, record: QuestionRecord) -> Option<QuestionRecord> {
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| *k == question_id) {
            return Some(std::mem::replace(existing, record));
        }
        self.entries.push((question_id, record));
        None
    }

    /// Looks up a question record by `question_id`.
    #[must_use]
    pub fn get(&self, question_id: u64) -> Option<&QuestionRecord> {
        self.entries
            .iter()
            .find(|(k, _)| *k == question_id)
            .map(|(_, v)| v)
    }

    /// Number of questions stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no questions are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// One downstream `settle_outcome` invocation recorded during question settlement.
#[derive(Debug, Clone, PartialEq)]
pub struct SettleOutcomeCall {
    /// Outcome identifier (`rcx`).
    pub outcome_id: u64,
    /// Settlement fraction (`xmm0`): canonical `+0.0` for losers, `1.0` for the winner.
    pub fraction: f64,
    /// Owned outcome description moved into `settle_outcome` (`r8`).
    pub description: String,
}

/// Error returned by [`settle_question`], matching the `#115` `sret` return layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuestionSettlementError {
    /// `question_id` absent from `questions` (`tag = 0x193`, `subcode = 0x08`).
    QuestionNotFound,
    /// Input outcome absent from `question.remaining_outcomes` (`tag = 0x191`).
    InvalidOutcome,
    /// More than one input outcome settled to `1.0` (`tag = 0x191`).
    DuplicateWinner,
    /// Input fraction is neither `0.0` (including `-0.0`) nor `1.0` (`tag = 0x191`).
    NonBinaryFraction,
    /// No input outcome settled to `1.0` (`tag = 0x191`).
    MissingWinner,
    /// `losers.len() + 1 != question.remaining_outcomes.len()` (`tag = 0x191`).
    IncompleteOutcomes,
    /// Downstream `settle_outcome` returned a non-`0x1a2` 112-byte error payload.
    SettleOutcomeFailed {
        /// First `u16` tag (`!= 0x1a2`) from the callee return buffer.
        tag: u16,
        /// Full 112-byte return buffer forwarded verbatim to the caller.
        raw: [u8; QUESTION_SETTLEMENT_OUT_SIZE],
    },
}

impl QuestionSettlementError {
    /// `u16` tag written at `out[0..2]`.
    #[must_use]
    pub const fn tag(&self) -> u16 {
        match self {
            Self::QuestionNotFound => QUESTION_SETTLEMENT_MISSING_QUESTION_TAG,
            Self::InvalidOutcome
            | Self::DuplicateWinner
            | Self::NonBinaryFraction
            | Self::MissingWinner
            | Self::IncompleteOutcomes => QUESTION_SETTLEMENT_TEXT_ERR_TAG,
            Self::SettleOutcomeFailed { tag, .. } => *tag,
        }
    }

    /// Subcode byte written at `out[2]` for tag `0x193`.
    #[must_use]
    pub const fn subcode(&self) -> Option<u8> {
        match self {
            Self::QuestionNotFound => Some(QUESTION_SETTLEMENT_MISSING_QUESTION_SUBCODE),
            _ => None,
        }
    }

    /// Static `.rodata` error message for tag `0x191` errors.
    #[must_use]
    pub const fn message(&self) -> Option<&'static str> {
        match self {
            Self::InvalidOutcome => Some(ERR_INVALID_OUTCOME),
            Self::DuplicateWinner => Some(ERR_INVALID_FRACTION),
            Self::NonBinaryFraction => Some(ERR_NOT_ZERO_OR_ONE),
            Self::MissingWinner => Some(ERR_MISSING_WINNER),
            Self::IncompleteOutcomes => Some(ERR_INCOMPLETE_OUTCOMES),
            Self::QuestionNotFound | Self::SettleOutcomeFailed { .. } => None,
        }
    }
}

/// Validates and settles a question exactly as implemented by node `#115`
/// `0x55d46f0` / `0x55d5540` / `0x2c5be90`.
///
/// Validation and settlement order:
/// 1. Looks up `question_id` in `questions`; absence returns
///    [`QuestionSettlementError::QuestionNotFound`] (`0x193`, subcode `0x08`).
/// 2. Iterates `named_outcome_fractions` (`L1Map::Small` in ring order or
///    `L1Map::Large` in ascending key order):
///    - Rejects any `outcome_id` not in `question.remaining_outcomes` with
///      [`QuestionSettlementError::InvalidOutcome`].
///    - If `fraction == 1.0`, records the winner, rejecting a second winner
///      with [`QuestionSettlementError::DuplicateWinner`].
///    - Else if `fraction == 0.0` (matching both `+0.0` and `-0.0`, while
///      rejecting `NaN` via IEEE-754 equality), pushes `(outcome_id, description)`
///      to `losers`.
///    - Otherwise returns [`QuestionSettlementError::NonBinaryFraction`].
/// 3. Requires a winner ([`QuestionSettlementError::MissingWinner`]) and
///    `losers.len() + 1 == question.remaining_outcomes.len()`
///    ([`QuestionSettlementError::IncompleteOutcomes`]).
/// 4. Collects `losers` mapped to canonical `+0.0` followed by the single winner
///    at `1.0`, and invokes `settle_outcome` in that exact order, short-circuiting
///    and forwarding the full 112-byte error record verbatim on the first non-`0x1a2`
///    failure.
pub fn settle_question<F>(
    questions: &QuestionMap,
    question_id: u64,
    named_outcome_fractions: L1Map<u64, (f64, String)>,
    mut settle_outcome: F,
) -> Result<(), QuestionSettlementError>
where
    F: FnMut(u64, f64, String) -> Result<(), [u8; QUESTION_SETTLEMENT_OUT_SIZE]>,
{
    let Some(question) = questions.get(question_id) else {
        drop(named_outcome_fractions);
        return Err(QuestionSettlementError::QuestionNotFound);
    };

    let mut winner: Option<(u64, String)> = None;
    let mut losers: Vec<(u64, String)> = Vec::new();

    let mut process_entry = |outcome_id: u64,
                             (fraction, description): (f64, String)|
     -> Result<(), QuestionSettlementError> {
        if !question.remaining_outcomes.contains(&outcome_id) {
            return Err(QuestionSettlementError::InvalidOutcome);
        }
        if fraction == 1.0 {
            if winner.is_some() {
                return Err(QuestionSettlementError::DuplicateWinner);
            }
            winner = Some((outcome_id, description));
        } else if fraction == 0.0 {
            losers.push((outcome_id, description));
        } else {
            return Err(QuestionSettlementError::NonBinaryFraction);
        }
        Ok(())
    };

    match named_outcome_fractions {
        L1Map::Small(deque) => {
            for (outcome_id, val) in deque {
                process_entry(outcome_id, val)?;
            }
        }
        L1Map::Large(tree) => {
            for (outcome_id, val) in tree {
                process_entry(outcome_id, val)?;
            }
        }
    }

    let Some((winner_outcome, winner_desc)) = winner else {
        return Err(QuestionSettlementError::MissingWinner);
    };
    if losers.len().wrapping_add(1) != question.remaining_outcomes.len() {
        return Err(QuestionSettlementError::IncompleteOutcomes);
    }

    let to_settle: Vec<(u64, f64, String)> = losers
        .into_iter()
        .map(|(outcome_id, description)| (outcome_id, 0.0_f64, description))
        .chain(std::iter::once((winner_outcome, 1.0_f64, winner_desc)))
        .collect();

    for (outcome_id, fraction, description) in to_settle {
        if let Err(raw) = settle_outcome(outcome_id, fraction, description) {
            let tag = u16::from_le_bytes([raw[0], raw[1]]);
            debug_assert_ne!(tag, QUESTION_SETTLEMENT_OK_TAG);
            return Err(QuestionSettlementError::SettleOutcomeFailed { tag, raw });
        }
    }

    Ok(())
}
