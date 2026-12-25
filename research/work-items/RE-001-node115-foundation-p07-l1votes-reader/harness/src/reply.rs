use vstate::{Action, VoteOut, VoteState};

/// One validatorL1Votes reply row from an (action, vote state) entry.
pub fn row((a, s): (&Action, &VoteState)) -> VoteOut {
    VoteOut::new(a, s)
}
