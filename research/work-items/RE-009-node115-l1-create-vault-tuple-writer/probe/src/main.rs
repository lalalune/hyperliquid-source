use node115_alt_trading_action_serialize::{types::Address, deploy, outcome, payloads::*, user, validator, vote_global};
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::{fs::File, hint::black_box, io::BufWriter};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn enc<T: Serialize>(x: &T) -> Vec<u8> { rmp_serde::to_vec_named(x).unwrap() }

fn ser_all<T: Serialize>() {
    black_box((|x: &T| rmp_serde::to_vec_named(x)) as fn(&T) -> Result<Vec<u8>, Error>);
    black_box((|x: &T| { let mut s = Serializer::new(Vec::new()).with_struct_map(); x.serialize(&mut s)?; Ok(s.into_inner()) }) as fn(&T) -> Result<Vec<u8>, Error>);
    black_box((|x: &T| rmp_serde::to_vec(x)) as fn(&T) -> Result<Vec<u8>, Error>);
    black_box((|x: &T, f: File| { let mut w = BufWriter::new(f); rmp_serde::encode::write_named(&mut w, x) }) as fn(&T, File) -> Result<(), Error>);
    black_box((|x: &T| serde_json::to_vec(x)) as fn(&T) -> serde_json::Result<Vec<u8>>);
    black_box((|x: &T| serde_json::to_vec_pretty(x)) as fn(&T) -> serde_json::Result<Vec<u8>>);
    black_box((|x: &T, f: File| serde_json::to_writer(BufWriter::new(f), x)) as fn(&T, File) -> serde_json::Result<()>);
    black_box((|x: &T, f: File| serde_json::to_writer_pretty(BufWriter::new(f), x)) as fn(&T, File) -> serde_json::Result<()>);
}

fn main() {
    black_box(enc::<(Address, Address, &'static CreateVaultAction)> as fn(&(Address, Address, &'static CreateVaultAction)) -> Vec<u8>);
    black_box(enc::<(Address, SubAccountModifyAction)> as fn(&(Address, SubAccountModifyAction)) -> Vec<u8>);
    black_box(enc::<(Address, CreateSubAccountAction)> as fn(&(Address, CreateSubAccountAction)) -> Vec<u8>);
    black_box(enc::<(Address, Address, &'static SpotSendAction)> as fn(&(Address, Address, &'static SpotSendAction)) -> Vec<u8>);
    black_box(enc::<(Address, CreateVaultAction)> as fn(&(Address, CreateVaultAction)) -> Vec<u8>);
    // Also include Vec<u64> so RawVecInner::grow_amortized keeps layout args
    black_box((|v: &mut Vec<u64>, x: u64| v.push(x)) as fn(&mut Vec<u64>, u64));
    ser_all::<user::NoopAction>();
    ser_all::<ApproveAgentAction3>();
    ser_all::<BatchModifyAction>();
    ser_all::<CancelAction>();
    ser_all::<CancelByCloidAction>();
    ser_all::<user::ClaimRewardsAction>();
    ser_all::<CreateSubAccountAction>();
    ser_all::<CreateVaultAction>();
    ser_all::<EvmRawTxAction>();
    ser_all::<ForceIncreaseEpochAction>();
    ser_all::<LiquidateAction>();
    ser_all::<LinkStakingUserAction>();
    ser_all::<ModifyAction>();
    ser_all::<NetChildVaultPositionsAction>();
    ser_all::<OrderAction>();
    ser_all::<RegisterReferrerAction>();
    ser_all::<RegisterValidatorAction>();
    ser_all::<validator::CValidatorAction>();
    ser_all::<ScheduleCancelAction>();
    ser_all::<SetDisplayNameAction>();
    ser_all::<vote_global::VoteGlobalAction>();
    ser_all::<vote_global::ValidatorL1VoteAction>();
    ser_all::<ValidatorL1StreamAction>();
    ser_all::<ValidatorL1StatusAction>();
    ser_all::<ValidatorL1UpdateReferenceOracleAction>();
    ser_all::<SetGlobalAction>();
    ser_all::<SetReferrerAction>();
    ser_all::<deploy::SpotDeployAction>();
    ser_all::<user::SpotUserAction>();
    ser_all::<SpotSendAction>();
    ser_all::<SignValidatorSetUpdateAction>();
    ser_all::<SubAccountModifyAction>();
    ser_all::<SubAccountTransferAction>();
    ser_all::<SubAccountSpotTransferAction>();
    ser_all::<TokenDelegateAction>();
    ser_all::<TwapCancelAction>();
    ser_all::<TwapOrderAction>();
    ser_all::<UpdateIsolatedMarginAction>();
    ser_all::<TopUpStrictIsolatedMarginAction>();
    ser_all::<UpdateUserLeverageAction>();
    ser_all::<UsdSendAction>();
    ser_all::<ValidatorSignWithdrawalAction>();
    ser_all::<VaultDistributeAction>();
    ser_all::<VaultModifyAction>();
    ser_all::<VaultTransferAction>();
    ser_all::<VoteEthDepositAction>();
    ser_all::<VoteEthFinalizedValidatorSetUpdateAction>();
    ser_all::<VoteEthFinalizedWithdrawalAction>();
    ser_all::<WithdrawAction3>();
    ser_all::<GovProposeAction>();
    ser_all::<GovVoteAction>();
    ser_all::<UsdClassTransferAction>();
    ser_all::<MultiSigAction>();
    ser_all::<ConvertToMultiSigUserAction>();
    ser_all::<ApproveBuilderFeeAction>();
    ser_all::<StartFeeTrialAction>();
    ser_all::<SystemBoleAction>();
    ser_all::<SystemSpotSendAction>();
    ser_all::<DeployerSendToEvmForFrozenUserAction>();
    ser_all::<SystemUsdClassTransferAction>();
    ser_all::<user::CSignerAction>();
    ser_all::<CWithdrawAction>();
    ser_all::<CDepositAction>();
    ser_all::<CUserModifyAction>();
    ser_all::<user::TestnetReassessFeesAction>();
    ser_all::<EvmUserModifyAction>();
    ser_all::<ReserveRequestWeightAction>();
    ser_all::<deploy::FinalizeEvmContractAction>();
    ser_all::<deploy::Hip3DeployAction>();
    ser_all::<SendAssetAction>();
    ser_all::<SystemApproveBuilderFeeAction>();
    ser_all::<SystemSendAssetAction>();
    ser_all::<user::AgentEnableDexAbstractionAction>();
    ser_all::<UserDexAbstractionAction>();
    ser_all::<BoleAction>();
    ser_all::<SendToEvmWithDataAction>();
    ser_all::<UserPortfolioMarginAction>();
    ser_all::<UserSetAbstractionAction>();
    ser_all::<AgentSetAbstractionAction>();
    ser_all::<user::UserOutcomeAction>();
    ser_all::<GossipPriorityBidAction>();
    ser_all::<AgentSendAssetAction>();
    ser_all::<Hip3LiquidatorTransferAction>();
    ser_all::<L1ValidatorVoteBridgeDepositAction>();
    ser_all::<deploy::AuthorizeAqav2RoleAction>();
    ser_all::<StakingLinkDisableTradingUserAction>();
    ser_all::<VoteL1HashAction>();
    ser_all::<VoteAbciDigestAction>();
    ser_all::<user::ActivateOutcomeDeployerAction>();
    ser_all::<TrailingStopOrderAction>();
    ser_all::<OutcomeDeployAction>();
    ser_all::<CDepositAction2>();
}
