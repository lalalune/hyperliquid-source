//! The chain state as one nested record, so that each record is read where its parent needs it.
use super::*;
use exch::*;
use std::collections::BTreeSet;

/// Parts of the exchange state. The names and order of the fields are ours.
#[derive(De)] pub struct Parts {
    pub a: Vec<trackers::PerpDex>, pub b: spot_evm::SpotClearinghouse, pub c: Reserves, pub d: trackers::AgentTracker, pub e: trackers::FeeTracker, pub f: trackers::FundingTracker,
    pub g: trackers::UserStates, pub h: SubAccountTracker, pub i: book::TwapTracker<book::PerpMarket>, pub j: book::TwapTracker<book::SpotMarket>, pub k: CStaking, pub l: staking::Staking,
    pub m: HashSignatureTracker<L1Hash>, pub n: HashSignatureTracker<AbciDigest>, pub o: bridge::Bridge2, pub p: PriorityTracker, pub q: oracle_hip3::ValidatorL1StreamTracker, pub r: agents::MultiSigTracker,
    pub s: agents::Context, pub t: ExchangeCounters, pub u: small::ErrDurGuard, pub v: BTreeSet<Address>, pub w: L1Map<User, trackers::Vault>, pub x: book::Books<book::PerpMarket>, pub y: book::Books<book::SpotMarket>,
}
fn pair<T: de::DeserializeOwned>(b: &[u8]) { use_it::<Vec<T>>(b); use_it::<L1Map<User, T>>(b); }
macro_rules! pairs { ($b: ident; $($t: ty),* $(,)?) => { $( pair::<$t>($b); )* } }
pub fn run(b: &[u8]) {
    use_it::<Parts>(b);
    pairs!(b; UniqueKeyState<(), H160, NoVoter, Time>, UniqueKeyState<UserUsd, Validator, CValidator, ()>, UniqueKeyState<Hash32, Validator, NoVoter, Signature>,
        UniqueKeyState<Hash32, Validator, NoVoter, ()>, UniqueKeyState<(), CValidator, CValidator, ()>);
    use_it::<votes::UnvalidatedOutcomeNameAndDescription>(b);
    use_it::<L1Map<String, votes::KeywordHint>>(b); use_it::<votes::RegisterTemplateGroupArgs>(b);
}
