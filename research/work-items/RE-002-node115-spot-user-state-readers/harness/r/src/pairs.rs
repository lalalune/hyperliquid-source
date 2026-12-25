//! Map rows, set members and small records reached from the exchange state decoder.
use super::*;
use std::collections::{BTreeSet, VecDeque};

/// What an account-abstraction setting applies to.
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AbstractionKind { Perp(exch::Perp), Spot(exch::Spot), Token(Token), Pdi(trackers::Pdi), ActivateDexAbstraction, ActivateUnifiedAccount, AllBoleTokens }
/// One quoted price of a liquidity range.
#[derive(De)] pub struct Point { #[serde(default)] pub o: Option<Oid>, pub p: spot_qty::Px }
/// Prices at one time.
#[derive(De)] pub struct OracleSnapshot { pub pxs2: Vec<oracle_hip3::OracleKindMap<oracle_hip3::OraclePx>> }
/// Stand-in for a 328-byte queued action; only size and the presence of drop glue are used.
#[derive(De)] pub struct Queued { pub a: [u64; 20], pub b: [u64; 18], pub s: String }

#[cfg(feature = "all_roots")]
pub fn run(b: &[u8]) {
    use_it::<L1Map<NoVoter, ()>>(b);
    use_it::<L1Map<exch::Date, Wei>>(b);
    use_it::<L1Map<User, BTreeSet<AbstractionKind>>>(b);
    use_it::<L1Map<Time, Vec<Queued>>>(b);
    use_it::<L1Map<CValidator, ValidatorState>>(b);
    use_it::<L1Map<CValidator, bool>>(b);
    use_it::<L1Map<CValidator, u8>>(b);
    use_it::<L1Map<User, ()>>(b);
    use_it::<L1Map<H160, ()>>(b);
    use_it::<L1Map<User, trackers::Vault>>(b);
    use_it::<exch::SeqMap<User, exch::AbstractionCounters>>(b);
    use_it::<L1Map<User, small::LatestValue<Px>>>(b);
    use_it::<L1Map<User, small::LatestValue<f64>>>(b);
    use_it::<L1Map<H160, small::LatestValue<f64>>>(b);
    use_it::<exch::SeqMap<User, book::BoleUserState>>(b);
    use_it::<exch::SeqMap<Address, trackers::NonceSetDe>>(b);
    use_it::<Vec<Point>>(b);
    use_it::<VecDeque<(Time, OracleSnapshot)>>(b);
    use_it::<L1Map<User, BTreeSet<(Address, Time)>>>(b);
    use_it::<exch::BackstopLiquidator>(b);
    use_it::<book::OpenOrderTracker>(b);
    use_it::<book::Level<book::PerpMarket>>(b);
    use_it::<votes::OutcomeDeployOperation>(b);
    use_it::<exch::ExchangeCounters>(b);
    abci::run(b);
}
