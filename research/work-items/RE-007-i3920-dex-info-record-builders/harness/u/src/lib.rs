#![forbid(unsafe_code)]
//! Upstream crate stand-in: the error type, the two registries and the id lookup the node calls through the GOT (0x469b1d0).
pub mod err;
pub use err::L1Error;

pub struct OutcomeRow {
    pub name: String,
    pub description: String,
    pub rest: [u64; 8],
}

pub struct QuestionRow {
    pub name: String,
    pub description: String,
    pub fallback_outcome: u64,
}

pub struct Outcomes {
    pub rows: Vec<(u64, OutcomeRow)>,
}

pub struct Questions {
    pub rows: Vec<(u64, QuestionRow)>,
}

/// What an id names: an outcome or a question, with the id and the borrowed row.
#[derive(Clone, Copy)]
pub enum Found<'a> {
    Outcome(u64, &'a OutcomeRow),
    Question(u64, &'a QuestionRow),
    Unknown,
}

#[inline(never)]
pub fn lookup<'a>(id: u64, outcomes: &'a Outcomes, questions: &'a Questions) -> Result<Found<'a>, L1Error> {
    if id == u64::MAX {
        return Err(L1Error::Amt(id));
    }
    if let Some((_, row)) = outcomes.rows.iter().find(|(k, _)| *k == id) {
        return Ok(Found::Outcome(id, row));
    }
    Ok(match questions.rows.iter().find(|(k, _)| *k == id) {
        Some((_, row)) => Found::Question(id, row),
        None => Found::Unknown,
    })
}
