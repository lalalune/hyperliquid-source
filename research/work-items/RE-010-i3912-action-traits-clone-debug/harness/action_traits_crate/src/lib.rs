//! `Serialize` side of the #115 `Action` enum: one struct per payload, tagged by `type`.
//!
//! The payloads live outside this module on purpose. rustc places `Serialize` impls by the
//! module of their type, and the target compiled the enum and its payloads in different
//! codegen units: its payload functions keep their full signatures.
#![forbid(unsafe_code)]
pub mod bytes;
pub mod deploy;
pub mod hex;
pub mod outcome;
pub mod payloads;
pub mod types;
pub mod unvalidated;
pub mod user;
pub mod validator;
pub mod vote_global;

use payloads::*;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufWriter;

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    Noop(user::NoopAction),
    #[serde(rename = "approveAgent")]
    ApproveAgent3(ApproveAgentAction3),
    BatchModify(BatchModifyAction),
    Cancel(CancelAction),
    CancelByCloid(CancelByCloidAction),
    ClaimRewards(user::ClaimRewardsAction),
    CreateSubAccount(CreateSubAccountAction),
    CreateVault(CreateVaultAction),
    EvmRawTx(EvmRawTxAction),
    #[serde(rename = "ForceIncreaseEpochAction")]
    ForceIncreaseEpoch(ForceIncreaseEpochAction),
    Liquidate(LiquidateAction),
    LinkStakingUser(LinkStakingUserAction),
    Modify(ModifyAction),
    #[serde(rename = "NetChildVaultPositionsAction")]
    NetChildVaultPositions(NetChildVaultPositionsAction),
    Order(OrderAction),
    RegisterReferrer(RegisterReferrerAction),
    #[serde(rename = "RegisterValidatorAction")]
    RegisterValidator(RegisterValidatorAction),
    #[serde(rename = "CValidatorAction")]
    CValidator(validator::CValidatorAction),
    ScheduleCancel(ScheduleCancelAction),
    SetDisplayName(SetDisplayNameAction),
    #[serde(rename = "VoteGlobalAction")]
    VoteGlobal(vote_global::VoteGlobalAction),
    ValidatorL1Vote(vote_global::ValidatorL1VoteAction),
    ValidatorL1Stream(ValidatorL1StreamAction),
    ValidatorL1Status(ValidatorL1StatusAction),
    ValidatorL1UpdateReferenceOracle(ValidatorL1UpdateReferenceOracleAction),
    #[serde(rename = "SetGlobalAction")]
    SetGlobal(SetGlobalAction),
    SetReferrer(SetReferrerAction),
    SpotDeploy(deploy::SpotDeployAction),
    SpotUser(user::SpotUserAction),
    SpotSend(SpotSendAction),
    #[serde(rename = "SignValidatorSetUpdateAction")]
    SignValidatorSetUpdate(SignValidatorSetUpdateAction),
    SubAccountModify(SubAccountModifyAction),
    SubAccountTransfer(SubAccountTransferAction),
    SubAccountSpotTransfer(SubAccountSpotTransferAction),
    TokenDelegate(TokenDelegateAction),
    TwapCancel(TwapCancelAction),
    TwapOrder(TwapOrderAction),
    UpdateIsolatedMargin(UpdateIsolatedMarginAction),
    #[serde(rename = "topUpIsolatedOnlyMargin")]
    TopUpStrictIsolatedMargin(TopUpStrictIsolatedMarginAction),
    #[serde(rename = "updateLeverage")]
    UpdateUserLeverage(UpdateUserLeverageAction),
    UsdSend(UsdSendAction),
    #[serde(rename = "ValidatorSignWithdrawalAction")]
    ValidatorSignWithdrawal(ValidatorSignWithdrawalAction),
    VaultDistribute(VaultDistributeAction),
    VaultModify(VaultModifyAction),
    VaultTransfer(VaultTransferAction),
    #[serde(rename = "VoteEthDepositAction")]
    VoteEthDeposit(VoteEthDepositAction),
    #[serde(rename = "VoteEthFinalizedValidatorSetUpdateAction")]
    VoteEthFinalizedValidatorSetUpdate(VoteEthFinalizedValidatorSetUpdateAction),
    #[serde(rename = "VoteEthFinalizedWithdrawalAction")]
    VoteEthFinalizedWithdrawal(VoteEthFinalizedWithdrawalAction),
    Withdraw3(WithdrawAction3),
    GovPropose(GovProposeAction),
    GovVote(GovVoteAction),
    UsdClassTransfer(UsdClassTransferAction),
    MultiSig(MultiSigAction),
    ConvertToMultiSigUser(ConvertToMultiSigUserAction),
    ApproveBuilderFee(ApproveBuilderFeeAction),
    StartFeeTrial(StartFeeTrialAction),
    #[serde(rename = "SystemBoleAction")]
    SystemBole(SystemBoleAction),
    #[serde(rename = "SystemSpotSendAction")]
    SystemSpotSend(SystemSpotSendAction),
    DeployerSendToEvmForFrozenUser(DeployerSendToEvmForFrozenUserAction),
    #[serde(rename = "SystemUsdClassTransferAction")]
    SystemUsdClassTransfer(SystemUsdClassTransferAction),
    #[serde(rename = "CSignerAction")]
    CSigner(user::CSignerAction),
    CWithdraw(CWithdrawAction),
    CDeposit(CDepositAction),
    CUserModify(CUserModifyAction),
    ReassessFees(user::TestnetReassessFeesAction),
    EvmUserModify(EvmUserModifyAction),
    ReserveRequestWeight(ReserveRequestWeightAction),
    FinalizeEvmContract(deploy::FinalizeEvmContractAction),
    #[serde(rename = "perpDeploy")]
    Hip3Deploy(deploy::Hip3DeployAction),
    SendAsset(SendAssetAction),
    #[serde(rename = "SystemApproveBuilderFeeAction")]
    SystemApproveBuilderFee(SystemApproveBuilderFeeAction),
    #[serde(rename = "SystemSendAssetAction")]
    SystemSendAsset(SystemSendAssetAction),
    AgentEnableDexAbstraction(user::AgentEnableDexAbstractionAction),
    UserDexAbstraction(UserDexAbstractionAction),
    #[serde(rename = "borrowLend")]
    Bole(BoleAction),
    SendToEvmWithData(SendToEvmWithDataAction),
    UserPortfolioMargin(UserPortfolioMarginAction),
    UserSetAbstraction(UserSetAbstractionAction),
    AgentSetAbstraction(AgentSetAbstractionAction),
    UserOutcome(user::UserOutcomeAction),
    GossipPriorityBid(GossipPriorityBidAction),
    AgentSendAsset(AgentSendAssetAction),
    Hip3LiquidatorTransfer(Hip3LiquidatorTransferAction),
    L1ValidatorVoteBridgeDeposit(L1ValidatorVoteBridgeDepositAction),
    AuthorizeAqav2Role(deploy::AuthorizeAqav2RoleAction),
    StakingLinkDisableTradingUser(StakingLinkDisableTradingUserAction),
    VoteL1Hash(VoteL1HashAction),
    VoteAbciDigest(VoteAbciDigestAction),
    ActivateOutcomeDeployer(user::ActivateOutcomeDeployerAction),
    #[serde(rename = "trailingStop")]
    TrailingStopOrder(TrailingStopOrderAction),
    OutcomeDeploy(OutcomeDeployAction),
    CDeposit2(CDepositAction2),
}

/// Maps with integer keys, which JSON writes as strings.
pub type Keyed = (
    BTreeMap<types::Asset, types::ChainId>,
    BTreeMap<types::Nonce, types::Index>,
    BTreeMap<vote_global::AssetWire, types::Leverage>,
    BTreeMap<vote_global::Quantity, vote_global::MarginTableId>,
);

/// Nonces in order.
pub fn nonces(maps: &Keyed) -> Vec<u64> {
    maps.1.keys().map(|nonce| nonce.0).collect()
}

/// Compact JSON of two maps with integer keys, in memory and in a file.
pub fn keyed_to_json(maps: &Keyed, file: File) -> serde_json::Result<Vec<u8>> {
    serde_json::to_writer(BufWriter::new(file), maps)?;
    serde_json::to_vec(maps)
}

/// Compact JSON. The target's library crate holds such a writer: the `#[inline(never)]`
/// generics it needs for buffered values are shared with the other copies.
pub fn to_json(action: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(action)
}

