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

#[derive(Serialize)]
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::*;
    use std::collections::BTreeSet;

    fn json(action: &Action) -> String {
        serde_json::to_string(action).unwrap()
    }

    fn order(order_type: OrderTypeWire, cloid: Option<Cloid>) -> Order {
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
                order(OrderTypeWire::Limit { tif: Tif::Gtc }, None),
                order(OrderTypeWire::Trigger(trigger), Some(Cloid([0x1f; 16]))),
            ],
            grouping: GroupingSerde::P(PriorityRate(5)),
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
                Unvalidated(crate::vote_global::PerpCoin("BTC".into())),
                Some(Unvalidated(5))
            )),
            r#"{"type":"VoteGlobalAction","dd":["BTC",5]}"#
        );
    }

    #[test]
    fn deployer_actions_nest_their_wrappers_transparently() {
        use crate::deploy::{Hip3DeployAction, Hip3StarOperation, Hip3StarProxyOperation};
        use crate::deploy::{SpotDeployAction, TokenSpec};
        use crate::unvalidated::{Unvalidated, UnvalidatedString, UnvalidatedVec};
        use crate::vote_global::{AssetWire, Token, TokenName, User};
        let string = |text: &str| UnvalidatedString(UnvalidatedCollection(text.into()));
        let action = Action::Hip3Deploy(Hip3DeployAction::Star {
            dex: string("xyz"),
            operation: Hip3StarOperation::Proxy(
                User(Address(H160([1; 20]))),
                Hip3StarProxyOperation::CancelAll {
                    assets: Some(UnvalidatedVec(UnvalidatedCollection(vec![AssetWire(7)]))),
                },
            ),
        });
        assert_eq!(
            json(&action),
            format!(
                r#"{{"type":"perpDeploy","star":{{"dex":"xyz","operation":{{"proxy":["0x{}",{{"cancelAll":{{"assets":[7]}}}}]}}}}}}"#,
                "01".repeat(20)
            )
        );
        let spec = || TokenSpec {
            name: TokenName("ABC".into()),
            sz_decimals: 2,
            wei_decimals: 8,
        };
        assert_eq!(
            json(&Action::SpotDeploy(SpotDeployAction::RegisterToken2 {
                spec: Unvalidated(spec()),
                max_gas: Unvalidated(9),
                full_name: None,
            })),
            r#"{"type":"spotDeploy","registerToken2":{"spec":{"name":"ABC","szDecimals":2,"weiDecimals":8},"maxGas":9}}"#
        );
        let genesis = |no_hyperliquidity| {
            json(&Action::SpotDeploy(SpotDeployAction::Genesis {
                token: Unvalidated(Token(3)),
                max_supply: string("100"),
                no_hyperliquidity,
            }))
        };
        assert_eq!(
            genesis(false),
            r#"{"type":"spotDeploy","genesis":{"token":3,"maxSupply":"100"}}"#
        );
        assert!(genesis(true).ends_with(r#""noHyperliquidity":true}}"#));
        // A null cap removes the cap and null cancelAll assets cancel every
        // asset (action-wire PerpDeploy/SetOpenInterestCaps and ProxyAction).
        let caps = Action::Hip3Deploy(Hip3DeployAction::SetOpenInterestCaps(UnvalidatedVec(
            UnvalidatedCollection(vec![
                (Unvalidated(crate::vote_global::PerpCoin("xyz:ABC".into())), None),
                (Unvalidated(crate::vote_global::PerpCoin("xyz:DEF".into())), Some(5)),
            ]),
        )));
        assert_eq!(
            json(&caps),
            r#"{"type":"perpDeploy","setOpenInterestCaps":[["xyz:ABC",null],["xyz:DEF",5]]}"#
        );
        let cancel_all = Action::Hip3Deploy(Hip3DeployAction::Star {
            dex: string("xyz"),
            operation: Hip3StarOperation::Proxy(
                User(Address(H160([1; 20]))),
                Hip3StarProxyOperation::CancelAll { assets: None },
            ),
        });
        assert_eq!(
            json(&cancel_all),
            format!(
                r#"{{"type":"perpDeploy","star":{{"dex":"xyz","operation":{{"proxy":["0x{}",{{"cancelAll":{{"assets":null}}}}]}}}}}}"#,
                "01".repeat(20)
            )
        );
    }

    #[test]
    fn jail_votes_carry_an_iso_time_and_unit_payloads_only_their_type() {
        use crate::user::{CSignerAction, NoopAction, Time};
        let vote = Action::CSigner(CSignerAction::VoteJail {
            signer: validator::CSigner(Address(H160([1; 20]))),
            jail_until: Time(chrono::DateTime::from_timestamp(0, 0).unwrap().naive_utc()),
        });
        assert_eq!(
            json(&vote),
            format!(
                r#"{{"type":"CSignerAction","voteJail":{{"signer":"0x{}","jail_until":"1970-01-01T00:00:00"}}}}"#,
                "01".repeat(20)
            )
        );
        assert_eq!(json(&Action::Noop(NoopAction)), r#"{"type":"noop"}"#);
    }

    #[test]
    #[should_panic(expected = "decimal overflow")]
    fn decimals_above_the_signed_range_panic() {
        decimal(1u64 << 63);
    }
}
