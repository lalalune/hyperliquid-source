//! Small records of the state machine that the larger decoders share.
use super::*;

/// ERC-20 contract linked to a Core token.
#[derive(De)] pub struct EvmContract { pub address: Address, pub evm_extra_wei_decimals: i8 }
/// Protocol version and the round it starts at.
#[derive(De)] pub struct Hardfork { pub version: u64, pub round: Round }
/// A software version by commit hash, with the time it was seen.
#[derive(De)] pub struct SeenVersion { pub version: Option<VisorHash>, pub time: Time }
/// Names a delayed action by the transaction that created it.
#[derive(De)] pub struct DelayedActionId { pub height: Round, pub tx_index: usize }
/// Limits how often a failing task may report.
#[derive(De)] pub struct ErrDurGuard { pub err_duration: Duration, pub first_err_time: Option<Time>, pub last_err_time: Option<Time> }
/// Wei locked until a time.
#[derive(De)] pub struct LockedWei { #[serde(rename = "t", alias = "locked_until")] pub t: Time, #[serde(rename = "w", alias = "wei")] pub w: Wei }
/// Newest value and when it was set.
#[derive(De)] pub struct LatestValue<V> { pub t: Time, pub v: V }
/// Exponentially decaying average.
#[derive(De)] pub struct DeterministicEma { pub num: f64, pub denom: f64, pub decay_duration: Duration, pub last_sample_time: Option<Time>, pub n_samples: usize }
/// Dutch auction for deployment gas.
#[derive(De)] pub struct GasAuction {
    pub bucket_guard: BucketGuard, pub start_gas_wei: Wei, pub end_gas_wei: Option<Wei>, pub token: Token,
    pub initial_gas_to_last_auction_gas_ratio: std::num::NonZeroU64, pub min_gas: Wei,
}
/// Next slice of a running TWAP order.
#[derive(De)] pub struct TwapHeapKey { pub next_slice_time: Time, pub user: User, pub twap_id: TwapId }
#[derive(De)] pub struct GasMinimum { pub gm: u64 }
/// How a trading account and a staking account are linked.
#[derive(De)] pub enum StakingLink { Requested { staking_user: User }, Linked { staking_user: User }, Staker { trading_user: User }, None }

pub fn run(b: &[u8]) {
    use_it::<EvmContract>(b); use_it::<Option<EvmContract>>(b);
    use_it::<Hardfork>(b); use_it::<Option<Hardfork>>(b);
    use_it::<SeenVersion>(b); use_it::<Option<SeenVersion>>(b);
    use_it::<DelayedActionId>(b); use_it::<Option<DelayedActionId>>(b);
    use_it::<ErrDurGuard>(b); use_it::<Option<ErrDurGuard>>(b);
    use_it::<LockedWei>(b); use_it::<Option<LockedWei>>(b);
    use_it::<LatestValue<f64>>(b); use_it::<LatestValue<Px>>(b);
    use_it::<DeterministicEma>(b); use_it::<Option<DeterministicEma>>(b);
    use_it::<GasAuction>(b); use_it::<Option<GasAuction>>(b);
    use_it::<TwapHeapKey>(b); use_it::<Option<TwapHeapKey>>(b);
    use_it::<GasMinimum>(b); use_it::<Option<GasMinimum>>(b);
    use_it::<StakingLink>(b);
    use_it::<Option<CValidatorAction>>(b); use_it::<Vec<CValidatorAction>>(b);
}

/// Stand-in wrapper whose reader forwards to H160.
pub struct VisorHash(pub H160);
impl<'de> serde::Deserialize<'de> for VisorHash { fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> { H160::deserialize(d).map(VisorHash) } }
