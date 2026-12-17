//! Payloads of an internally tagged enum, read back from serde's buffered content.
#![allow(dead_code)]
pub mod outcome;
pub mod payloads;
pub mod types;
use payloads::*;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    #[serde(rename = "approveAgent")]
    ApproveAgent3(ApproveAgentAction3),
    BatchModify(BatchModifyAction),
    Cancel(CancelAction),
    CancelByCloid(CancelByCloidAction),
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
    RegisterReferrer(RegisterReferrerAction),
    #[serde(rename = "RegisterValidatorAction")]
    RegisterValidator(RegisterValidatorAction),
    ScheduleCancel(ScheduleCancelAction),
    SetDisplayName(SetDisplayNameAction),
    ValidatorL1Stream(ValidatorL1StreamAction),
    ValidatorL1Status(ValidatorL1StatusAction),
    ValidatorL1UpdateReferenceOracle(ValidatorL1UpdateReferenceOracleAction),
    #[serde(rename = "SetGlobalAction")]
    SetGlobal(SetGlobalAction),
    SetReferrer(SetReferrerAction),
    SpotSend(SpotSendAction),
    #[serde(rename = "SignValidatorSetUpdateAction")]
    SignValidatorSetUpdate(SignValidatorSetUpdateAction),
    SubAccountModify(SubAccountModifyAction),
    SubAccountTransfer(SubAccountTransferAction),
    SubAccountSpotTransfer(SubAccountSpotTransferAction),
    TokenDelegate(TokenDelegateAction),
    TwapCancel(TwapCancelAction),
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
    CWithdraw(CWithdrawAction),
    CDeposit(CDepositAction),
    CUserModify(CUserModifyAction),
    EvmUserModify(EvmUserModifyAction),
    ReserveRequestWeight(ReserveRequestWeightAction),
    SendAsset(SendAssetAction),
    #[serde(rename = "SystemApproveBuilderFeeAction")]
    SystemApproveBuilderFee(SystemApproveBuilderFeeAction),
    #[serde(rename = "SystemSendAssetAction")]
    SystemSendAsset(SystemSendAssetAction),
    UserDexAbstraction(UserDexAbstractionAction),
    #[serde(rename = "borrowLend")]
    Bole(BoleAction),
    SendToEvmWithData(SendToEvmWithDataAction),
    UserPortfolioMargin(UserPortfolioMarginAction),
    UserSetAbstraction(UserSetAbstractionAction),
    AgentSetAbstraction(AgentSetAbstractionAction),
    GossipPriorityBid(GossipPriorityBidAction),
    AgentSendAsset(AgentSendAssetAction),
    Hip3LiquidatorTransfer(Hip3LiquidatorTransferAction),
    L1ValidatorVoteBridgeDeposit(L1ValidatorVoteBridgeDepositAction),
    StakingLinkDisableTradingUser(StakingLinkDisableTradingUserAction),
    VoteL1Hash(VoteL1HashAction),
    VoteAbciDigest(VoteAbciDigestAction),
    #[serde(rename = "trailingStop")]
    TrailingStopOrder(TrailingStopOrderAction),
    OutcomeDeploy(OutcomeDeployAction),
    CDeposit2(CDepositAction2),
    Order(OrderAction),
    TwapOrder(TwapOrderAction),
}


pub fn pack(b: &[u8]) -> bool { std::hint::black_box(rmp_serde::from_slice::<Action>(b)).is_ok() }
pub fn json(s: &str) -> bool { std::hint::black_box(serde_json::from_str::<Action>(s)).is_ok() }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_are_read_back_from_buffered_content() {
        let text = r#"{"type":"cancel","cancels":[{"asset":3,"o":7}]}"#;
        for action in [serde_json::from_str(text).unwrap(), rmp_serde::from_slice(&cancel(b"cancels")).unwrap()] {
            let Action::Cancel(c) = action else { panic!("wrong variant") };
            let row = &c.cancels.0 .0[0];
            assert_eq!((row.a.0, row.o.0, c.f), (3, 7, false));
        }
        assert!(!json(&text.replace("cancels", "cancelz")) && !pack(&cancel(b"cancelz")));
        assert!(!json(&text.replace("\"asset\"", "\"o\"")));
    }

    fn cancel(field: &[u8]) -> Vec<u8> {
        let s = |b: &[u8]| [&[0xa0 | b.len() as u8], b].concat();
        [&[0x82][..], &s(b"type"), &s(b"cancel"), &s(field), &[0x91, 0x82], &s(b"a"), &[3], &s(b"oid"), &[7]].concat()
    }
}
