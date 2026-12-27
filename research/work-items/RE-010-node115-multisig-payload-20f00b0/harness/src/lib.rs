#![forbid(unsafe_code)]

//! Payloads of an internally tagged enum, read back from serde's buffered content.
#![allow(dead_code)]
pub mod info;
pub mod outcome;
pub mod payloads;
pub mod perp;
pub mod types;
pub mod validator;
pub mod vote;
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
    ClaimRewards(payloads::ClaimRewardsAction),
    Noop(payloads::NoopAction),
    AgentEnableDexAbstraction(payloads::AgentEnableDexAbstractionAction),
    FinalizeEvmContract(payloads::FinalizeEvmContractAction),
    AuthorizeAqav2Role(payloads::AuthorizeAqav2RoleAction),
    PerpDeploy(perp::PerpDeployAction),
    SpotDeploy(perp::SpotDeployAction),
    #[serde(rename = "VoteGlobalAction")]
    VoteGlobal(vote::VoteGlobalAction),
    ValidatorL1Vote(vote::DeployerChange),
    #[serde(rename = "CValidatorAction")]
    CValidator(validator::CValidatorAction),
    #[serde(rename = "CSignerAction")]
    CSigner(validator::CSignerAction),
    UserOutcome(outcome::UserOutcomeAction),
    ActivateOutcomeDeployer(outcome::ActivateOutcomeDeployerAction),
    SpotUser(outcome::SpotUserAction),
    VaultRelationship(info::VaultChange),
}

/// Other owners of the same collections: whole-map iteration keeps the B-tree walkers out of line.
pub mod walk {
    use crate::types::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::hint::black_box;
    #[inline(never)]
    pub fn rows<K, V>(m: BTreeMap<K, V>) {
        for r in m {
            black_box(&r);
        }
    }
    #[inline(never)]
    pub fn keys<K>(m: BTreeSet<K>) {
        for r in m {
            black_box(&r);
        }
    }
    #[inline(never)]
    pub fn owner<T>(make: fn() -> T) -> bool {
        let v = make();
        let w = make();
        black_box(&v);
        black_box(&w);
        let n = black_box(1) == 1;
        if n {
            drop(v);
        }
        drop(black_box(w));
        n
    }
    pub fn all() {
        owner(black_box::<fn() -> BTreeSet<ValidatorProfile>>(
            BTreeSet::new,
        ));
        keys::<Address>(black_box(BTreeSet::new()));
        keys::<Asset>(black_box(BTreeSet::new()));
        rows::<Address, u64>(black_box(BTreeMap::new()));
        rows::<Hash, Signature>(black_box(BTreeMap::new()));
    }
}

/// Payloads read outside `Action`; the tag of the first is the target's, the second is a stand-in.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum OtherAction {
    ReassessFees(payloads::TestnetReassessFeesAction),
    LeverageLimit(payloads::LeverageLimitAction),
}

fn both<T: serde::de::DeserializeOwned>(b: &[u8], s: &str) -> bool {
    std::hint::black_box(rmp_serde::from_slice::<T>(b)).is_ok()
        | std::hint::black_box(serde_json::from_str::<T>(s)).is_ok()
}
pub fn pack(b: &[u8]) -> bool {
    std::hint::black_box(rmp_serde::from_slice::<Action>(b)).is_ok()
}
pub fn json(s: &str) -> bool {
    std::hint::black_box(serde_json::from_str::<Action>(s)).is_ok()
}
pub fn other(s: &str) -> bool {
    both::<OtherAction>(s.as_bytes(), s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<Action, String> {
        serde_json::from_str(text).map_err(|e| e.to_string())
    }

    #[test]
    fn deployment_operations() {
        let halt = r#"{"type":"perpDeploy","haltTrading":{"coin":"x:A","isHalted":true}}"#;
        let Ok(Action::PerpDeploy(perp::PerpDeployAction::HaltTrading { coin, is_halted })) =
            read(halt)
        else {
            panic!()
        };
        assert!(coin.0 .0 == "x:A" && is_halted);
        assert!(read(&halt.replace("isHalted", "halted")).is_err());
        let spot = r#"{"type":"spotDeploy","registerSpot":{"tokens":[1,0]}}"#;
        assert!(matches!(
            read(spot),
            Ok(Action::SpotDeploy(
                perp::SpotDeployAction::RegisterSpot { .. }
            ))
        ));
    }

    #[test]
    fn votes_and_parsed_order_wires() {
        let vote = r#"{"type":"VoteGlobalAction","g":{"description":"d","marginTiers":[{"lowerBound":1,"maxLeverage":3}]}}"#;
        assert!(matches!(
            read(vote),
            Ok(Action::VoteGlobal(vote::VoteGlobalAction::G_(_)))
        ));
        assert!(
            read(&vote.replace(":3}", ":0}")).is_err(),
            "leverage is non-zero"
        );
        let order = r#"{"type":"order","orders":[{"a":1,"b":true,"p":"5","s":"7","r":false,"t":{"limit":{"tif":"Gtc"}}}],"grouping":"na"}"#;
        let Ok(Action::Order(o)) = read(order) else {
            panic!()
        };
        assert_eq!((o.orders[0].p, o.orders[0].s), (5, 7));
        assert_eq!(read(&order.replace("\"5\"", "\"x\"")).err().unwrap(), "1 1");
    }
}
