#![allow(unused)]

#[inline(never)]
fn read_s<T: serde::de::DeserializeOwned>(s: &str) { let _ = std::hint::black_box(serde_json::from_str::<T>(s)); }
#[inline(never)]
fn read_b<T: serde::de::DeserializeOwned>(s: &[u8]) { let _ = std::hint::black_box(serde_json::from_slice::<T>(s)); }

/// The spot state transitions look users up too, so hashing a key has callers besides the insertion.
type SpotUsers = indexmap::IndexMap<crate::User, crate::book::SpotUserState>;
fn spot_lookup(m: &SpotUsers, k: &crate::User) -> Option<usize> { m.get_index_of(k) }
fn spot_change(m: &mut SpotUsers, k: &crate::User) -> bool { m.get_mut(k).is_some() }
fn spot_forget(m: &mut SpotUsers, k: &crate::User) -> Option<crate::book::SpotUserState> { m.swap_remove(k) }
pub fn json_all(b: &str) {
    std::hint::black_box((spot_lookup as fn(_, _) -> _, spot_change as fn(_, _) -> _, spot_forget as fn(_, _) -> _));
    read_s::<crate::exch::SeqMap<crate::User, crate::book::SpotUserState>>(b);
    read_b::<crate::exch::SeqMap<crate::User, crate::book::SpotUserState>>(b.as_bytes());
    read_s::<crate::oracle_hip3::SettledOutcomeHistory>(b);
    read_b::<crate::oracle_hip3::SettledOutcomeHistory>(b.as_bytes());
    read_s::<crate::oracle_hip3::OutcomeTracker>(b);
    read_b::<crate::oracle_hip3::OutcomeTracker>(b.as_bytes());
    read_s::<crate::exch::OutcomeSideSpec>(b);
    read_b::<crate::exch::OutcomeSideSpec>(b.as_bytes());
    read_s::<crate::exch::OutcomeSpec>(b);
    read_b::<crate::exch::OutcomeSpec>(b.as_bytes());
    read_s::<crate::exch::SettledOutcomeSpec>(b);
    read_b::<crate::exch::SettledOutcomeSpec>(b.as_bytes());
    read_s::<crate::exch::QuestionSpec>(b);
    read_b::<crate::exch::QuestionSpec>(b.as_bytes());
    read_s::<crate::exch::SettledQuestionSpec>(b);
    read_b::<crate::exch::SettledQuestionSpec>(b.as_bytes());
    read_s::<crate::exch::DeployerState>(b);
    read_b::<crate::exch::DeployerState>(b.as_bytes());
    read_s::<crate::exch::SubAccountTracker>(b);
    read_b::<crate::exch::SubAccountTracker>(b.as_bytes());
    read_s::<crate::exch::UserCloidTracker>(b);
    read_b::<crate::exch::UserCloidTracker>(b.as_bytes());
    read_s::<crate::exch::CloidTracker>(b);
    read_b::<crate::exch::CloidTracker>(b.as_bytes());
    read_s::<crate::exch::Hip3BackstopLiquidatorState>(b);
    read_b::<crate::exch::Hip3BackstopLiquidatorState>(b.as_bytes());
    read_s::<crate::exch::ExchangeCounters>(b);
    read_b::<crate::exch::ExchangeCounters>(b.as_bytes());
    read_s::<crate::exch::CumFunding>(b);
    read_b::<crate::exch::CumFunding>(b.as_bytes());
    read_s::<crate::exch::Position>(b);
    read_b::<crate::exch::Position>(b.as_bytes());
    read_s::<crate::exch::BackstopLiquidatorTokenParams>(b);
    read_b::<crate::exch::BackstopLiquidatorTokenParams>(b.as_bytes());
    read_s::<crate::exch::Reserves>(b);
    read_b::<crate::exch::Reserves>(b.as_bytes());
    read_s::<crate::exch::VipFees>(b);
    read_b::<crate::exch::VipFees>(b.as_bytes());
    read_s::<crate::exch::GossipPriorityParams>(b);
    read_b::<crate::exch::GossipPriorityParams>(b.as_bytes());
    read_s::<crate::exch::PriorityRateDelayParams>(b);
    read_b::<crate::exch::PriorityRateDelayParams>(b.as_bytes());
    read_s::<crate::exch::GossipPriorityGasAuction>(b);
    read_b::<crate::exch::GossipPriorityGasAuction>(b.as_bytes());
    read_s::<crate::exch::PriorityTracker>(b);
    read_b::<crate::exch::PriorityTracker>(b.as_bytes());
    read_s::<crate::exch::BackstopLiquidator>(b);
    read_b::<crate::exch::BackstopLiquidator>(b.as_bytes());
    read_s::<crate::book::PerpData>(b);
    read_b::<crate::book::PerpData>(b.as_bytes());
    read_s::<crate::book::UserData>(b);
    read_b::<crate::book::UserData>(b.as_bytes());
    read_s::<crate::book::OpenOrderTracker>(b);
    read_b::<crate::book::OpenOrderTracker>(b.as_bytes());
    read_s::<crate::trackers::FeeTracker>(b);
    read_b::<crate::trackers::FeeTracker>(b.as_bytes());
    read_s::<crate::trackers::FundingTracker>(b);
    read_b::<crate::trackers::FundingTracker>(b.as_bytes());
    read_s::<crate::trackers::AgentTracker>(b);
    read_b::<crate::trackers::AgentTracker>(b.as_bytes());
    read_s::<crate::trackers::UserStates>(b);
    read_b::<crate::trackers::UserStates>(b.as_bytes());
}
