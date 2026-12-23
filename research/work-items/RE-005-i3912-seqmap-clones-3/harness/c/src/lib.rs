//! Clone instances of the state structs that hold SeqMap (IndexMap) fields.
use family_b::{book, exch, oracle_hip3, spot_evm, trackers};
fn one<T: Clone>(b: &[u8]) {
    let p = std::hint::black_box(b.as_ptr() as *const T);
    std::hint::black_box(unsafe { &*p }.clone());
}
pub fn run(b: &[u8]) {
    one::<book::Book<book::PerpMarket>>(b);
    one::<book::Book<book::SpotMarket>>(b);
    one::<book::UserData>(b);
    one::<book::OpenOrderTracker>(b);
    one::<exch::SubAccountTracker>(b);
    one::<exch::UserCloidTracker>(b);
    one::<exch::CloidTracker>(b);
    one::<exch::Hip3BackstopLiquidatorState>(b);
    one::<exch::PriorityTracker>(b);
    one::<exch::BackstopLiquidator>(b);
    one::<oracle_hip3::SettledOutcomeHistory>(b);
    one::<oracle_hip3::OutcomeTracker>(b);
    one::<spot_evm::SpotMeta>(b);
    one::<spot_evm::SpotClearinghouse>(b);
    one::<trackers::FeeTracker>(b);
    one::<trackers::FundingTracker>(b);
    one::<trackers::AgentTracker>(b);
    one::<trackers::UserStates>(b);
}
