//! JSON and MessagePack writers of small records in several containers.
use node115_alt_trading_action_serialize::{
    deploy, payloads::*, user, validator, vote_global, Action,
};
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::{collections::BTreeMap, fs::File, hint::black_box, io::BufWriter};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn ser_extra<T: Serialize>() {
    black_box(
        (|x: &Option<T>| {
            let mut s = Serializer::new(Vec::new()).with_struct_map();
            x.serialize(&mut s)?;
            Ok(s.into_inner())
        }) as fn(&Option<T>) -> Result<Vec<u8>, Error>,
    );
    black_box(
        (|x: &Vec<T>| {
            let mut s = Serializer::new(Vec::new()).with_struct_map();
            x.serialize(&mut s)?;
            Ok(s.into_inner())
        }) as fn(&Vec<T>) -> Result<Vec<u8>, Error>,
    );
    black_box(
        (|x: &Option<T>| serde_json::to_vec_pretty(x))
            as fn(&Option<T>) -> serde_json::Result<Vec<u8>>,
    );
    black_box(
        (|x: &Vec<T>| serde_json::to_vec_pretty(x)) as fn(&Vec<T>) -> serde_json::Result<Vec<u8>>,
    );
    black_box(
        (|x: &BTreeMap<String, T>| serde_json::to_vec(x))
            as fn(&BTreeMap<String, T>) -> serde_json::Result<Vec<u8>>,
    );
    black_box(
        (|x: &BTreeMap<String, T>| rmp_serde::to_vec_named(x))
            as fn(&BTreeMap<String, T>) -> Result<Vec<u8>, Error>,
    );
    black_box(
        (|x: &(u64, T)| rmp_serde::to_vec_named(x)) as fn(&(u64, T)) -> Result<Vec<u8>, Error>,
    );
    black_box(
        (|x: &(u64, T)| serde_json::to_vec(x)) as fn(&(u64, T)) -> serde_json::Result<Vec<u8>>,
    );
}

use node115_alt_trading_action_serialize::types::{Address, Hash, Units};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UsdMove {
    destination: Address,
    usd: Units,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccessItem {
    address: Address,
    storage_keys: Vec<Hash>,
}

#[derive(Serialize)]
enum Mode {
    Normal,
    Fallback,
}

#[derive(Serialize)]
struct Class {
    class: Mode,
    timestamp: Units,
}

#[derive(Serialize)]
struct Stamped {
    timestamp: Units,
    class: Mode,
}

#[derive(Serialize)]
struct MaxLeverage(u8);

#[derive(Serialize)]
struct Unvalidated<T>(T);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RawMarginTier {
    lower_bound: Unvalidated<u64>,
    max_leverage: Unvalidated<MaxLeverage>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Table {
    description: String,
    margin_tiers: Vec<RawMarginTier>,
}

#[derive(Serialize)]
enum Operation {
    Insert(u64, RawMarginTier),
    Table {
        id: u64,
        tier: RawMarginTier,
        last: Unvalidated<MaxLeverage>,
    },
    Tiers(Table),
}

#[derive(Serialize)]
#[serde(tag = "type")]
enum Request {
    Risk(Operation),
}

fn main() {
    ser_extra::<UsdMove>();
    ser_extra::<AccessItem>();
    ser_extra::<Class>();
    ser_extra::<Stamped>();
    ser_extra::<Request>();
    black_box((|v: &mut Vec<u64>, x: u64| v.push(x)) as fn(&mut Vec<u64>, u64));
    ser_extra::<Action>();
    black_box(
        (|x: &Action| serde_json::to_value(x))
            as fn(&Action) -> serde_json::Result<serde_json::Value>,
    );
    black_box((|x: &Action| serde_json::to_string(x)) as fn(&Action) -> serde_json::Result<String>);
    black_box(
        (|x: &Action| serde_json::to_string_pretty(x)) as fn(&Action) -> serde_json::Result<String>,
    );
    black_box(
        (|x: &Option<Action>| rmp_serde::to_vec_named(x))
            as fn(&Option<Action>) -> Result<Vec<u8>, Error>,
    );
    black_box(
        (|x: &Vec<Action>| rmp_serde::to_vec_named(x))
            as fn(&Vec<Action>) -> Result<Vec<u8>, Error>,
    );
    black_box(
        (|x: &Vec<Action>| serde_json::to_vec(x))
            as fn(&Vec<Action>) -> serde_json::Result<Vec<u8>>,
    );
    black_box(
        (|x: &Action, f: File| serde_json::to_writer(BufWriter::new(f), x))
            as fn(&Action, File) -> serde_json::Result<()>,
    );
    black_box(
        (|x: &Action, f: File| serde_json::to_writer_pretty(BufWriter::new(f), x))
            as fn(&Action, File) -> serde_json::Result<()>,
    );
    ser_extra::<user::NoopAction>();
    ser_extra::<ApproveAgentAction3>();
    ser_extra::<BatchModifyAction>();
    ser_extra::<CancelAction>();
    ser_extra::<CancelByCloidAction>();
    ser_extra::<user::ClaimRewardsAction>();
    ser_extra::<CreateSubAccountAction>();
    ser_extra::<CreateVaultAction>();
    ser_extra::<EvmRawTxAction>();
    ser_extra::<ForceIncreaseEpochAction>();
    ser_extra::<LiquidateAction>();
    ser_extra::<LinkStakingUserAction>();
    ser_extra::<ModifyAction>();
    ser_extra::<NetChildVaultPositionsAction>();
    ser_extra::<OrderAction>();
    ser_extra::<RegisterReferrerAction>();
    ser_extra::<RegisterValidatorAction>();
    ser_extra::<validator::CValidatorAction>();
    ser_extra::<ScheduleCancelAction>();
    ser_extra::<SetDisplayNameAction>();
    ser_extra::<vote_global::VoteGlobalAction>();
    ser_extra::<vote_global::ValidatorL1VoteAction>();
    ser_extra::<ValidatorL1StreamAction>();
    ser_extra::<ValidatorL1StatusAction>();
    ser_extra::<ValidatorL1UpdateReferenceOracleAction>();
    ser_extra::<SetGlobalAction>();
    ser_extra::<SetReferrerAction>();
    ser_extra::<deploy::SpotDeployAction>();
    ser_extra::<user::SpotUserAction>();
    ser_extra::<SpotSendAction>();
    ser_extra::<SignValidatorSetUpdateAction>();
    ser_extra::<SubAccountModifyAction>();
    ser_extra::<SubAccountTransferAction>();
    ser_extra::<SubAccountSpotTransferAction>();
    ser_extra::<TokenDelegateAction>();
    ser_extra::<TwapCancelAction>();
    ser_extra::<TwapOrderAction>();
    ser_extra::<UpdateIsolatedMarginAction>();
    ser_extra::<TopUpStrictIsolatedMarginAction>();
    ser_extra::<UpdateUserLeverageAction>();
    ser_extra::<UsdSendAction>();
    ser_extra::<ValidatorSignWithdrawalAction>();
    ser_extra::<VaultDistributeAction>();
    ser_extra::<VaultModifyAction>();
    ser_extra::<VaultTransferAction>();
    ser_extra::<VoteEthDepositAction>();
    ser_extra::<VoteEthFinalizedValidatorSetUpdateAction>();
    ser_extra::<VoteEthFinalizedWithdrawalAction>();
    ser_extra::<WithdrawAction3>();
    ser_extra::<GovProposeAction>();
    ser_extra::<GovVoteAction>();
    ser_extra::<UsdClassTransferAction>();
    ser_extra::<MultiSigAction>();
    ser_extra::<ConvertToMultiSigUserAction>();
    ser_extra::<ApproveBuilderFeeAction>();
    ser_extra::<StartFeeTrialAction>();
    ser_extra::<SystemBoleAction>();
    ser_extra::<SystemSpotSendAction>();
    ser_extra::<DeployerSendToEvmForFrozenUserAction>();
    ser_extra::<SystemUsdClassTransferAction>();
    ser_extra::<user::CSignerAction>();
    ser_extra::<CWithdrawAction>();
    ser_extra::<CDepositAction>();
    ser_extra::<CUserModifyAction>();
    ser_extra::<user::TestnetReassessFeesAction>();
    ser_extra::<EvmUserModifyAction>();
    ser_extra::<ReserveRequestWeightAction>();
    ser_extra::<deploy::FinalizeEvmContractAction>();
    ser_extra::<deploy::Hip3DeployAction>();
    ser_extra::<SendAssetAction>();
    ser_extra::<SystemApproveBuilderFeeAction>();
    ser_extra::<SystemSendAssetAction>();
    ser_extra::<user::AgentEnableDexAbstractionAction>();
    ser_extra::<UserDexAbstractionAction>();
    ser_extra::<BoleAction>();
    ser_extra::<SendToEvmWithDataAction>();
    ser_extra::<UserPortfolioMarginAction>();
    ser_extra::<UserSetAbstractionAction>();
    ser_extra::<AgentSetAbstractionAction>();
    ser_extra::<user::UserOutcomeAction>();
    ser_extra::<GossipPriorityBidAction>();
    ser_extra::<AgentSendAssetAction>();
    ser_extra::<Hip3LiquidatorTransferAction>();
    ser_extra::<L1ValidatorVoteBridgeDepositAction>();
    ser_extra::<deploy::AuthorizeAqav2RoleAction>();
    ser_extra::<StakingLinkDisableTradingUserAction>();
    ser_extra::<VoteL1HashAction>();
    ser_extra::<VoteAbciDigestAction>();
    ser_extra::<user::ActivateOutcomeDeployerAction>();
    ser_extra::<TrailingStopOrderAction>();
    ser_extra::<OutcomeDeployAction>();
    ser_extra::<CDepositAction2>();
}
