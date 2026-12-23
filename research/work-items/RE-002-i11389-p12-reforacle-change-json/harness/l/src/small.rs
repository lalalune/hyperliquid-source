//! Small records of the state machine that the larger decoders share.
use super::*;

/// ERC-20 contract linked to a Core token.
#[derive(Ser, PartialEq)] pub struct EvmContract { pub address: Address, pub evm_extra_wei_decimals: i8 }
/// Protocol version and the round it starts at.
#[derive(Ser, Default, PartialEq)] pub struct Hardfork { pub version: u64, pub round: Round }
/// A software version by commit hash, with the time it was seen.
#[derive(Ser, PartialEq)] pub struct SeenVersion { pub version: Option<H160>, pub time: Time }
/// Names a delayed action by the transaction that created it.
#[derive(Ser, PartialEq)] pub struct DelayedActionId { pub height: Round, pub tx_index: usize }
/// Limits how often a failing task may report.
#[derive(Ser, Default, PartialEq)] pub struct ErrDurGuard { pub err_duration: Duration, pub first_err_time: Option<Time>, pub last_err_time: Option<Time> }
/// Wei locked until a time.
#[derive(Ser, PartialEq)] pub struct LockedWei { #[serde(rename = "t")] pub t: Time, #[serde(rename = "w")] pub w: Wei }
/// Newest value and when it was set.
#[derive(Ser, PartialEq)] pub struct LatestValue<V> { pub t: Time, pub v: V }
/// Exponentially decaying average.
#[derive(Ser, PartialEq)] pub struct DeterministicEma { pub num: f64, pub denom: f64, pub decay_duration: Duration, pub last_sample_time: Option<Time>, pub n_samples: usize }
/// Dutch auction for deployment gas.
#[derive(Ser, PartialEq)] pub struct GasAuction {
    pub bucket_guard: BucketGuard, pub start_gas_wei: Wei, pub end_gas_wei: Option<Wei>, pub token: Token,
    pub initial_gas_to_last_auction_gas_ratio: std::num::NonZeroU64, pub min_gas: Wei,
}
/// Next slice of a running TWAP order.
#[derive(Ser, PartialEq, Eq, PartialOrd, Ord)] pub struct TwapHeapKey { pub next_slice_time: Time, pub user: User, pub twap_id: TwapId }
#[derive(Ser, PartialEq)] pub struct GasMinimum { pub gm: u64 }
/// How a trading account and a staking account are linked.
#[derive(Ser, PartialEq)] pub enum StakingLink { Requested { staking_user: User }, Linked { staking_user: User }, Staker { trading_user: User }, None }

pub fn run() {
    all::<EvmContract>();
    all::<Hardfork>();
    all::<SeenVersion>();
    all::<DelayedActionId>();
    all::<ErrDurGuard>();
    all::<LockedWei>();
    all::<LatestValue<f64>>();
    all::<LatestValue<Px>>();
    all::<DeterministicEma>();
    all::<GasAuction>();
    all::<TwapHeapKey>();
    all::<GasMinimum>();
    all::<StakingLink>();
    all::<Vec<CValidatorAction>>();
}
