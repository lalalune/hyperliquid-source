//! The maps to read.
use super::*;
use exch::*;
#[derive(De)] pub struct Maps { pub qts: SeqMap<Question, QuestionSpec>, pub sqs: SeqMap<SettledQuestion, SettledQuestionSpec> }
#[derive(De)] pub struct JsonMaps { pub qts: SeqMap<Question, QuestionSpec> }
/// Outcome sets are also consumed one by one (RE-002-i3929-elf-question-seq).
#[cfg(feature = "outcome-iter")] #[inline(never)]
pub fn advance_outcomes(i: &mut std::collections::btree_set::IntoIter<Outcome>) -> Option<Outcome> { i.next() }
pub fn rmp(b: &[u8]) {
    #[cfg(feature = "outcome-iter")] std::hint::black_box(advance_outcomes as fn(_) -> _);
    use_it::<Maps>(b);
}
#[inline(never)]
pub fn json(s: &str) { let _ = std::hint::black_box(serde_json::from_str::<JsonMaps>(s)); }
