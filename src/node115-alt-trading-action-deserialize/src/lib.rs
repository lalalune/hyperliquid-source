//! `Deserialize` side of the #115 `Action` enum: one struct per payload, tagged by `type`.
//!
//! Type and variant names follow the expectation strings of the target's decoders where it has one.
//! `node115-alt-trading-action-serialize` is the writing side; it stays a separate crate because one
//! type with both derives does not compile to either side's code.
#![forbid(unsafe_code)]
pub mod bytes;
pub mod decode;
pub mod deploy;
pub mod outcome;
pub mod payloads;
pub mod types;
pub mod unvalidated;
pub mod user;
pub mod validator;
pub mod vote_global;

use payloads::*;
use serde::Deserialize;

#[derive(Deserialize)]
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{L1Map, OidOrCloid, OrderTypeWire};
    use crate::vote_global::{SetBole, VoteGlobalAction};

    fn read(text: &str) -> Result<Action, String> {
        serde_json::from_str(text).map_err(|e| e.to_string())
    }

    fn error(text: &str) -> String {
        read(text).err().expect("must be rejected")
    }

    /// 0x21d57a0 and 0x21d5a80 of #115 name an array of length 2 for a price row that is too short.
    #[test]
    fn global_prices_are_arrays_of_two() {
        let action = |row: &str| {
            format!(r#"{{"type":"SetGlobalAction","pxs":[{row}],"externalPerpPxs":[],"usdtUsdcPx":null,"nativePx":null}}"#)
        };
        let Ok(Action::SetGlobal(set)) = read(&action(r#"["1.5",null]"#)) else {
            panic!("a price and a missing price")
        };
        let [first, second] = &set.pxs.0[0].0;
        assert_eq!((first.as_ref().map(|p| p.0.as_str()), second.is_none()), (Some("1.5"), true));
        assert_eq!(error(&action(r#"["1.5"]"#)), "invalid length 1, expected an array of length 2");
        assert!(error(&action(r#"["1.5",null,null]"#)).starts_with("invalid length 3"));
    }

    #[test]
    fn cancels_take_short_and_long_keys_and_no_others() {
        for row in [r#"{"a":7,"o":9}"#, r#"{"asset":7,"oid":9}"#] {
            let Ok(Action::Cancel(action)) =
                read(&format!(r#"{{"type":"cancel","cancels":[{row}]}}"#))
            else {
                panic!("{row}")
            };
            assert_eq!((action.cancels.0[0].a.0, action.cancels.0[0].o.0), (7, 9));
        }
        assert!(
            error(r#"{"type":"cancel","cancels":[{"a":7,"o":9,"x":1}]}"#)
                .contains("unknown field `x`")
        );
        assert!(error(r#"{"type":"cancel","cancels":[{"a":7}]}"#).contains("missing field `o`"));
    }

    #[test]
    fn modified_orders_are_named_by_number_or_cloid_and_scaled_by_eight_decimals() {
        let order = |oid: &str, size: &str| {
            format!(
                r#"{{"type":"batchModify","modifies":[{{"oid":{oid},"order":{{"a":1,"b":true,"p":"2.5","s":"{size}","r":false,"t":{{"limit":{{"tif":"Gtc"}}}}}}}}]}}"#
            )
        };
        let Ok(Action::BatchModify(action)) = read(&order("5", "0.00000001")) else {
            panic!()
        };
        let wire = &action.modifies.0[0];
        assert!(matches!(wire.oid, OidOrCloid::Oid(_)));
        assert_eq!((wire.order.limit_px, wire.order.sz), (250_000_000, 1));
        assert!(matches!(wire.order.order_type, OrderTypeWire::Limit { .. }));
        let Ok(Action::BatchModify(action)) =
            read(&order(&format!("\"0x{}\"", "ab".repeat(16)), "1"))
        else {
            panic!()
        };
        assert!(matches!(&action.modifies.0[0].oid, OidOrCloid::Cloid(id) if id.0 .0 == [0xab; 16]));
        assert!(error(&order("5", "0.000000001")).contains("too many decimals"));
    }

    #[test]
    fn order_builder_without_sub_builder_shares_decodes() {
        // The signed builder body omits `s` when shares are empty
        // (action-wire Builder), so the JSON form with only `b`/`f`
        // must decode the same as an explicit empty `s`.
        let user = format!("0x{}", "11".repeat(20));
        for builder in [
            format!(r#"{{"b":"{user}","f":10}}"#),
            format!(r#"{{"b":"{user}","f":10,"s":[]}}"#),
        ] {
            let text = format!(
                r#"{{"type":"order","orders":[{{"a":1,"b":true,"p":"2.5","s":"1","r":true,"t":{{"trigger":{{"isMarket":true,"triggerPx":"2.4","tpsl":"sl"}}}}}}],"grouping":"normalTpsl","builder":{builder}}}"#
            );
            let Ok(Action::Order(action)) = read(&text) else {
                panic!("{text}")
            };
            let info = action.builder.expect("builder present");
            assert_eq!(info.f.0, 10);
            assert!(info.s.is_empty());
        }
    }

    #[test]
    fn votes_use_their_wire_letters() {
        let vote = |body: &str| match read(&format!(r#"{{"type":"VoteGlobalAction",{body}}}"#)) {
            Ok(Action::VoteGlobal(vote)) => vote,
            other => panic!("{body}: {:?}", other.err()),
        };
        let user = format!("0x{}", "01".repeat(20));
        assert!(matches!(
            vote(&format!(r#""A":["{user}",true]"#)),
            VoteGlobalAction::QuarantineUser(_, true)
        ));
        assert!(matches!(
            vote(r#""gg":{"i":true,"s":4}"#),
            VoteGlobalAction::SetEvmBlockDuration { i: true, .. }
        ));
        assert!(matches!(
            vote(r#""DD":{"ri":{"t":3,"s":true}}"#),
            VoteGlobalAction::DD(SetBole::ResetIndex { s: true, .. })
        ));
        assert!(read(r#"{"type":"VoteGlobalAction","QuarantineUser":[]}"#).is_err());
    }

    #[test]
    fn maps_are_rows_or_objects_with_unique_keys() {
        let map = |text: &str| serde_json::from_str::<L1Map<u32, bool>>(text);
        assert!(
            matches!(map("[[2,true],[1,false]]"), Ok(L1Map::Ring(rows)) if rows == [(1, false), (2, true)])
        );
        assert!(map("[[2,true],[2,false]]")
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate key"));
        let rows = |n: u32| {
            format!(
                "[{}]",
                (0..n)
                    .map(|k| format!("[{k},true]"))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        assert!(matches!(map(&rows(64)), Ok(L1Map::Ring(_))));
        assert!(matches!(map(&rows(65)), Ok(L1Map::Tree(_))));
    }

    #[test]
    fn hexadecimal_values_have_exact_or_bounded_lengths() {
        use crate::bytes::{H160, U256};
        let text = |digits: usize| format!("\"0x{}\"", "1".repeat(digits));
        assert!(serde_json::from_str::<H160>(&text(40)).is_ok());
        let error = serde_json::from_str::<H160>(&text(38))
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("0x-prefixed or not") && error.contains("length of 40"),
            "{error}"
        );
        assert_eq!(
            serde_json::from_str::<U256>("\"0x0102\"").unwrap().0 .0,
            [0x102, 0, 0, 0]
        );
        assert!(serde_json::from_str::<U256>(&text(66)).is_err());
        assert!(serde_json::from_str::<U256>("\"0x\"").is_err());
    }

    #[test]
    fn perp_deploy_null_cap_and_null_cancel_all_assets_decode() {
        // A null cap removes the cap and null cancelAll assets cancel every
        // asset (action-wire PerpDeploy/SetOpenInterestCaps and ProxyAction).
        assert!(read(
            r#"{"type":"perpDeploy","setOpenInterestCaps":[["xyz:ABC",null],["xyz:DEF",5]]}"#
        )
        .is_ok());
        let user = format!("0x{}", "01".repeat(20));
        assert!(read(&format!(
            r#"{{"type":"perpDeploy","star":{{"dex":"xyz","operation":{{"proxy":["{user}",{{"cancelAll":{{"assets":null}}}}]}}}}}}"#
        ))
        .is_ok());
        assert!(read(&format!(
            r#"{{"type":"perpDeploy","star":{{"dex":"xyz","operation":{{"proxy":["{user}",{{"cancelAll":{{"assets":[7]}}}}]}}}}}}"#
        ))
        .is_ok());
    }

    #[test]
    fn unknown_action_types_are_rejected() {
        assert!(error(r#"{"type":"cancelEverything"}"#).contains("unknown variant"));
        assert!(error(r#"{"cancels":[]}"#).contains("missing field `type`"));
    }

    #[test]
    fn validator_profile_ignores_trailing_segments_like_115() {
        // decode.rs and bytes.rs keep the #115 readers: three segments here, any after them ignored.
        // The four decoder edits of 2026-12-19 (70aab5258d, 9f2f97903f, fa3460fab7, 7eaa0026c8) changed
        // registered RE-010-alt-action-deserializers windows; with all four reverted (2026-12-22) the rebuild
        // reproduces the stored bodies (source-edits-2026-12-22.log in that packet).
        use crate::types::ValidatorProfile;
        let val = format!("0x{}", "11".repeat(20));
        let signer = format!("0x{}", "22".repeat(20));
        for text in [
            format!(r#""100-{val}-{signer}""#),
            format!(r#""100-{val}-{signer}-extra""#),
            format!(r#""100-{val}-{signer}-""#),
        ] {
            let Ok(profile) = serde_json::from_str::<ValidatorProfile>(&text) else {
                panic!("#115 accepts {text}");
            };
            assert_eq!(profile.power, 100);
            assert_eq!(profile.validator.0 .0, [0x11; 20]);
            assert_eq!(profile.signer.0 .0, [0x22; 20]);
        }
        assert!(serde_json::from_str::<ValidatorProfile>(&format!(r#""100-{val}""#)).is_err());
    }
}
