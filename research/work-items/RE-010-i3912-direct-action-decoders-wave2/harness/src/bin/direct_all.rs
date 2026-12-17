
use alt_action_readers::{all_payloads, keep, MpSlice};
use node115_alt_trading_action_deserialize::{self, payloads::*, *};
use serde::{de::IgnoredAny, Deserialize};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
#[inline(never)]
pub fn keep_ignore(d: &'static mut MpSlice) -> Result<IgnoredAny, rmp_serde::decode::Error> {
    Deserialize::deserialize(d)
}

fn main() {
    all_payloads();
    keep::<Action>();
    keep::<AgentSendAssetAction>();
    keep::<AgentSetAbstractionAction>();
    keep::<ApproveAgentAction3>();
    keep::<ApproveBuilderFeeAction>();
    keep::<BatchModifyAction>();
    keep::<BoleAction>();
    keep::<CDepositAction>();
    keep::<CDepositAction2>();
    keep::<CUserModifyAction>();
    keep::<CWithdrawAction>();
    keep::<CancelAction>();
    keep::<CancelByCloidAction>();
    keep::<ConvertToMultiSigUserAction>();
    keep::<CreateSubAccountAction>();
    keep::<CreateVaultAction>();
    keep::<DeployerSendToEvmForFrozenUserAction>();
    keep::<EvmRawTxAction>();
    keep::<EvmUserModifyAction>();
    keep::<ForceIncreaseEpochAction>();
    keep::<GossipPriorityBidAction>();
    keep::<GovProposeAction>();
    keep::<GovVoteAction>();
    keep::<Hip3LiquidatorTransferAction>();
    keep::<L1ValidatorVoteBridgeDepositAction>();
    keep::<LinkStakingUserAction>();
    keep::<LiquidateAction>();
    keep::<ModifyAction>();
    keep::<MultiSigAction>();
    keep::<NetChildVaultPositionsAction>();
    keep::<OrderAction>();
    keep::<OutcomeDeployAction>();
    keep::<RegisterReferrerAction>();
    keep::<RegisterValidatorAction>();
    keep::<ReserveRequestWeightAction>();
    keep::<ScheduleCancelAction>();
    keep::<SendAssetAction>();
    keep::<SendToEvmWithDataAction>();
    keep::<SetDisplayNameAction>();
    keep::<SetGlobalAction>();
    keep::<SetReferrerAction>();
    keep::<SignValidatorSetUpdateAction>();
    keep::<SpotSendAction>();
    keep::<StakingLinkDisableTradingUserAction>();
    keep::<StartFeeTrialAction>();
    keep::<SubAccountModifyAction>();
    keep::<SubAccountSpotTransferAction>();
    keep::<SubAccountTransferAction>();
    keep::<SystemApproveBuilderFeeAction>();
    keep::<SystemBoleAction>();
    keep::<SystemSendAssetAction>();
    keep::<SystemSpotSendAction>();
    keep::<SystemUsdClassTransferAction>();
    keep::<TokenDelegateAction>();
    keep::<TopUpStrictIsolatedMarginAction>();
    keep::<TrailingStopOrderAction>();
    keep::<TwapCancelAction>();
    keep::<TwapOrderAction>();
    keep::<UpdateIsolatedMarginAction>();
    keep::<UpdateUserLeverageAction>();
    keep::<UsdClassTransferAction>();
    keep::<UsdSendAction>();
    keep::<UserDexAbstractionAction>();
    keep::<UserPortfolioMarginAction>();
    keep::<UserSetAbstractionAction>();
    keep::<ValidatorL1StatusAction>();
    keep::<ValidatorL1StreamAction>();
    keep::<ValidatorL1UpdateReferenceOracleAction>();
    keep::<ValidatorSignWithdrawalAction>();
    keep::<VaultDistributeAction>();
    keep::<VaultModifyAction>();
    keep::<VaultTransferAction>();
    keep::<VoteAbciDigestAction>();
    keep::<VoteEthDepositAction>();
    keep::<VoteEthFinalizedValidatorSetUpdateAction>();
    keep::<VoteEthFinalizedWithdrawalAction>();
    keep::<VoteL1HashAction>();
    keep::<WithdrawAction3>();
    keep::<deploy::AuthorizeAqav2RoleAction>();
    keep::<deploy::FinalizeEvmContractAction>();
    keep::<deploy::Hip3DeployAction>();
    keep::<deploy::SpotDeployAction>();
    keep::<user::ActivateOutcomeDeployerAction>();
    keep::<user::AgentEnableDexAbstractionAction>();
    keep::<user::CSignerAction>();
    keep::<user::ClaimRewardsAction>();
    keep::<user::NoopAction>();
    keep::<user::SpotUserAction>();
    keep::<user::TestnetReassessFeesAction>();
    keep::<user::UserOutcomeAction>();
    keep::<validator::CValidatorAction>();
    keep::<vote_global::ValidatorL1VoteAction>();
    keep::<vote_global::VoteGlobalAction>();
    black_box(keep_ignore as fn(_) -> _);
}
