//! The insertion-ordered maps this packet reads, one reader per wire format.
use super::*;
use exch::*;

#[derive(De)] pub struct Rmp {
    pub fees: SeqMap<User, book::FeeUserState>,
    pub extra: SeqMap<User, Vec<agents::ExtraAgent>>,
    pub sub: SeqMap<User, Vec<records::SubAccount>>,
    pub sots: SeqMap<SettledOutcome, SettledOutcomeSpec>,
    pub qts: SeqMap<Question, QuestionSpec>,
    pub nonces: SeqMap<Address, trackers::NonceSetV>,
    pub cloids: SeqMap<User, UserCloidTracker>,
    pub perp: SeqMap<User, book::PerpUserState>,
    pub spot: SeqMap<User, book::SpotUserState>,
}
#[derive(De)] pub struct Json {
    pub sots: SeqMap<SettledOutcome, SettledOutcomeSpec>,
    pub qts: SeqMap<Question, QuestionSpec>,
    pub nonces: SeqMap<Address, trackers::NonceSetV>,
    pub cloids: SeqMap<User, UserCloidTracker>,
    pub perp: SeqMap<User, book::PerpUserState>,
    pub spot: SeqMap<User, book::SpotUserState>,
    pub fees: SeqMap<User, book::FeeUserState>,
    pub extra: SeqMap<User, Vec<agents::ExtraAgent>>,
    pub sub: SeqMap<User, Vec<records::SubAccount>>,
}
pub fn rmp(b: &[u8]) { use_it::<Rmp>(b); }
#[inline(never)]
pub fn json(s: &str) { let _ = std::hint::black_box(serde_json::from_str::<Json>(s)); }
