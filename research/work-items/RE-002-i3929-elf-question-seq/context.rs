#[derive(De)]
pub struct Questions {
    qts: exch::SeqMap<exch::Question, exch::QuestionSpec>,
    ots: exch::SeqMap<exch::Outcome, exch::OutcomeSpec>,
    otq: exch::SeqMap<exch::Outcome, exch::Question>,
}
#[inline(never)]
fn advance_outcomes(i: &mut std::collections::btree_set::IntoIter<exch::Outcome>) -> Option<exch::Outcome> {
    i.next()
}
