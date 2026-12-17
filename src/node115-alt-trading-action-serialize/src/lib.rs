//! `Serialize` side of the #115 `Action` enum: one struct per payload, tagged by `type`.
//!
//! The payloads live outside this module on purpose. rustc places `Serialize` impls by the
//! module of their type, and the target compiled the enum and its payloads in different
//! codegen units: its payload functions keep their full signatures.
#![forbid(unsafe_code)]
pub mod bytes;
pub mod hex;
pub mod outcome;
pub mod payloads;
pub mod types;
pub mod unvalidated;
pub mod validator;
pub mod vote_global;

use payloads::*;
use serde::Serialize;

#[derive(Serialize)]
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
    #[serde(rename = "VoteGlobalAction")]
    VoteGlobal(vote_global::VoteGlobalAction),
    #[serde(rename = "CValidatorAction")]
    CValidator(validator::CValidatorAction),
}

/// Compact JSON. The target's library crate holds such a writer: the `#[inline(never)]`
/// generics it needs for buffered values are shared with the other copies.
pub fn to_json(action: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(action)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::*;
    use std::collections::BTreeSet;

    fn json(action: &Action) -> String {
        serde_json::to_string(action).unwrap()
    }

    fn order(order_type: OrderType, cloid: Option<Cloid>) -> Order {
        Order {
            asset: 7,
            is_buy: true,
            limit_px: 1_250_000_000,
            sz: 100_000_000,
            reduce_only: false,
            order_type,
            cloid,
        }
    }

    #[test]
    fn orders_use_short_keys_and_decimal_strings() {
        let trigger = Trigger {
            is_market: true,
            trigger_px: 1,
            tpsl: Tpsl::Sl,
        };
        let action = Action::Order(OrderAction {
            orders: vec![
                order(OrderType::Limit(Limit { tif: Tif::Gtc }), None),
                order(OrderType::Trigger(trigger), Some(Cloid([0x1f; 16]))),
            ],
            grouping: Grouping::P(5),
            builder: None,
        });
        let cloid = "1f".repeat(16);
        assert_eq!(
            json(&action),
            format!(
                r#"{{"type":"order","orders":[{{"a":7,"b":true,"p":"12.5","s":"1","r":false,"t":{{"limit":{{"tif":"Gtc"}}}}}},{{"a":7,"b":true,"p":"12.5","s":"1","r":false,"t":{{"trigger":{{"isMarket":true,"triggerPx":"0.00000001","tpsl":"sl"}}}},"c":"0x{cloid}"}}],"grouping":{{"p":5}}}}"#
            )
        );
    }

    #[test]
    fn false_flags_are_omitted() {
        let cancel = |f| {
            json(&Action::Cancel(CancelAction {
                cancels: UnvalidatedCollection(vec![Cancel {
                    a: Asset(1),
                    o: Oid(2),
                }]),
                f,
            }))
        };
        assert_eq!(
            cancel(false),
            r#"{"type":"cancel","cancels":[{"a":1,"o":2}]}"#
        );
        assert_eq!(
            cancel(true),
            r#"{"type":"cancel","cancels":[{"a":1,"o":2}],"f":true}"#
        );
    }

    #[test]
    fn maps_are_lists_of_pairs_in_both_representations() {
        let rows = [(Address(H160([1; 20])), BTreeSet::from([Asset(3), Asset(4)]))];
        let request = |map| {
            serde_json::to_string(&LiquidateRequest::Cross {
                liquidator_to_assets: Some(map),
            })
            .unwrap()
        };
        let ring = request(L1Map::Ring(rows.clone().into()));
        assert_eq!(ring, request(L1Map::Tree(rows.into())));
        assert_eq!(
            ring,
            format!(
                r#"{{"Cross":{{"liquidator_to_assets":[["0x{}",[3,4]]]}}}}"#,
                "01".repeat(20)
            )
        );
    }

    #[test]
    fn numbers_drop_leading_zeros_and_byte_strings_keep_them() {
        let text = |value: U256| serde_json::to_string(&value).unwrap();
        assert_eq!(text(U256([0; 4])), r#""0x0""#);
        assert_eq!(text(U256([0x0a4b1, 0, 0, 0])), r#""0xa4b1""#);
        assert_eq!(
            text(U256([0, 0, 0, 1 << 63])),
            format!(r#""0x8{}""#, "0".repeat(63))
        );
        let bytes = |bytes| serde_json::to_string(&EvmBytes { bytes, shared: 0 }).unwrap();
        assert_eq!(bytes(vec![]), r#""0x""#);
        assert_eq!(bytes(vec![0, 0x1f]), r#""0x001f""#);
    }

    #[test]
    fn votes_are_tagged_by_type_and_short_name() {
        use crate::unvalidated::Unvalidated;
        use crate::validator::{CSigner, NodeIp};
        use crate::vote_global::{SetBole, User, VoteGlobalAction as Vote};
        let vote = |vote| json(&Action::VoteGlobal(vote));
        let address = || Address(H160([1; 20]));
        let text = "01".repeat(20);
        assert_eq!(vote(Vote::T_), r#"{"type":"VoteGlobalAction","t":null}"#);
        assert_eq!(
            vote(Vote::A(User(address()), true)),
            format!(r#"{{"type":"VoteGlobalAction","A":["0x{text}",true]}}"#)
        );
        assert_eq!(
            vote(Vote::S {
                s: CSigner(address())
            }),
            format!(r#"{{"type":"VoteGlobalAction","S":{{"s":"0x{text}"}}}}"#)
        );
        assert_eq!(
            vote(Vote::Z(crate::validator::CValidator(address()), false)),
            format!(r#"{{"type":"VoteGlobalAction","Z":["0x{text}",false]}}"#)
        );
        assert_eq!(
            vote(Vote::Aa_(NodeIp::Ip([10, 0, 0, 7].into()), false)),
            r#"{"type":"VoteGlobalAction","aa":[{"Ip":"10.0.0.7"},false]}"#
        );
        assert_eq!(
            vote(Vote::DD(SetBole::Pmu(3))),
            r#"{"type":"VoteGlobalAction","DD":{"pmu":3}}"#
        );
        assert_eq!(
            vote(Vote::Dd_(
                Unvalidated(crate::vote_global::PerpCoin(Text("BTC".into()))),
                Some(Unvalidated(5))
            )),
            r#"{"type":"VoteGlobalAction","dd":["BTC",5]}"#
        );
    }

    #[test]
    #[should_panic(expected = "decimal overflow")]
    fn decimals_above_the_signed_range_panic() {
        decimal(1 << 63);
    }
}
