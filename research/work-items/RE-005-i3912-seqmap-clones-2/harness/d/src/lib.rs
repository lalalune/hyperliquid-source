//! Each SeqMap (IndexMap) clone instantiated once, in a crate of its own, behind a function pointer.
use family_b::exch::SeqMap;
fn one<T: Clone>(b: &[u8]) {
    let f: fn(&T) -> T = T::clone;
    let p = std::hint::black_box(b.as_ptr() as *const T);
    std::hint::black_box(std::hint::black_box(f)(unsafe { &*p }));
}
pub fn run(b: &[u8]) {
    one::<SeqMap<family_b::Address, family_b::User>>(b);
    one::<SeqMap<family_b::User, family_b::User>>(b);
    one::<SeqMap<family_b::Address, family_b::trackers::NonceSetDe>>(b);
    one::<SeqMap<family_b::exch::BoleToken, family_b::exch::BackstopLiquidatorTokenParams>>(b);
    one::<SeqMap<family_b::exch::Cloid, family_b::Oid>>(b);
    one::<SeqMap<family_b::Oid, family_b::exch::Cloid>>(b);
    one::<SeqMap<family_b::exch::Outcome, family_b::exch::OutcomeSpec>>(b);
    one::<SeqMap<family_b::exch::Outcome, family_b::exch::Question>>(b);
    one::<SeqMap<family_b::exch::Perp, f64>>(b);
    one::<SeqMap<family_b::exch::Perp, family_b::Ntl>>(b);
    one::<SeqMap<family_b::exch::Question, family_b::exch::QuestionSpec>>(b);
    one::<SeqMap<family_b::exch::SettledOutcome, family_b::exch::SettledOutcomeSpec>>(b);
    one::<SeqMap<family_b::exch::SettledOutcome, family_b::exch::SettledQuestion>>(b);
    one::<SeqMap<family_b::exch::SettledQuestion, family_b::exch::SettledQuestionSpec>>(b);
    one::<SeqMap<family_b::Oid, family_b::book::BookOrderKey>>(b);
    one::<SeqMap<family_b::exch::Perp, family_b::book::PerpData>>(b);
    one::<SeqMap<family_b::Token, family_b::exch::Outcome>>(b);
    one::<SeqMap<family_b::User, (family_b::Address, family_b::Time)>>(b);
    one::<SeqMap<family_b::User, family_b::agents::MainAgent>>(b);
    one::<SeqMap<family_b::User, family_b::book::FeeUserState>>(b);
    one::<SeqMap<family_b::User, family_b::book::PerpUserState>>(b);
    one::<SeqMap<family_b::User, family_b::book::SpotUserState>>(b);
    one::<SeqMap<family_b::User, family_b::exch::PriorityGasPaid>>(b);
    one::<SeqMap<family_b::User, String>>(b);
    one::<SeqMap<family_b::User, u64>>(b);
    one::<SeqMap<family_b::User, family_b::exch::UserCloidTracker>>(b);
    one::<SeqMap<family_b::User, family_b::book::UserData>>(b);
    one::<SeqMap<family_b::User, Vec<family_b::agents::ExtraAgent>>>(b);
    one::<SeqMap<family_b::User, Vec<family_b::records::SubAccount>>>(b);
    // AgentTracker nonces (RE-009-abci-agent-drop: SeqMap<Address, VecDeque<u64>>, 64 B buckets).
    one::<SeqMap<family_b::Address, std::collections::VecDeque<u64>>>(b);
    // serde_json::Map with preserve_order: IndexMap<String, Value>, 104 B buckets.
    one::<indexmap::IndexMap<String, serde_json::Value>>(b);
}
