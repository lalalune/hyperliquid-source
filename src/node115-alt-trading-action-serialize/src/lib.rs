//! `Serialize` side of the #115 `Action` enum: one struct per payload, tagged by `type`.
#![forbid(unsafe_code)]
pub mod hex;
pub mod types;

use serde::Serialize;
use std::collections::BTreeSet;
use types::*;

pub(crate) fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveAgentAction3 {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub agent_address: Address,
    pub agent_name: Option<AgentName>,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchModifyAction {
    pub modifies: Vec<Modify>,
    #[serde(skip_serializing_if = "is_default")]
    pub a: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelAction {
    pub cancels: Vec<Cancel>,
    #[serde(skip_serializing_if = "is_default")]
    pub f: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelByCloidAction {
    pub cancels: Vec<CancelByCloid>,
    #[serde(skip_serializing_if = "is_default")]
    pub f: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSubAccountAction {
    pub name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVaultAction {
    pub name: String,
    pub description: String,
    pub initial_usd: Units,
    pub nonce: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_usdc_fee: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvmRawTxAction {
    pub data: EvmBytes,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ForceIncreaseEpochAction {
    pub validators_and_signatures: L1Map<Hash, Signature>,
    pub new_active_epoch: Epoch,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiquidateAction {
    pub user: Address,
    pub default_liquidator: Address,
    pub request: LiquidationRequest,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkStakingUserAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub is_finalize: bool,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModifyAction {
    pub oid: OrderId,
    pub order: Order,
    #[serde(skip_serializing_if = "is_default")]
    pub a: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetChildVaultPositionsAction {
    pub child_vault_addresses: BTreeSet<Address>,
    pub assets: BTreeSet<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterReferrerAction {
    pub code: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterValidatorAction {
    pub validator: Hash,
    pub signature: ValidatorSignature,
    pub cold_user: Address,
    pub cold_user_signature: Signature,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleCancelAction {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetDisplayNameAction {
    pub display_name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatorL1StreamAction {
    pub risk_free_rate: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatorL1StatusAction {
    pub v: Option<Address>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatorL1UpdateReferenceOracleAction {
    pub oracle_pxs: L1Map<String, String>,
    pub external_perp_pxs: L1Map<String, String>,
    pub scalar_updates: ScalarUpdates,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetGlobalAction {
    pub pxs: Rows,
    pub external_perp_pxs: L1Map<String, String>,
    pub usdt_usdc_px: Option<String>,
    pub native_px: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetReferrerAction {
    pub code: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpotSendAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: String,
    pub token: String,
    pub amount: Amount,
    pub time: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignValidatorSetUpdateAction {
    pub validator_set: ValidatorSet,
    pub signature: Signature,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubAccountModifyAction {
    pub sub_account_user: Address,
    pub name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubAccountTransferAction {
    pub sub_account_user: Address,
    pub is_deposit: bool,
    pub usd: Units,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubAccountSpotTransferAction {
    pub sub_account_user: Address,
    pub is_deposit: bool,
    pub token: String,
    pub amount: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenDelegateAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub validator: Address,
    pub wei: Units,
    pub is_undelegate: bool,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TwapCancelAction {
    pub a: u32,
    pub t: Units,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateIsolatedMarginAction {
    pub asset: u32,
    pub is_buy: bool,
    pub ntli: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TopUpStrictIsolatedMarginAction {
    pub asset: u32,
    pub leverage: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateUserLeverageAction {
    pub asset: u32,
    pub is_cross: bool,
    pub leverage: Leverage,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsdSendAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: String,
    pub amount: String,
    pub time: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatorSignWithdrawalAction {
    pub user: Address,
    pub destination: Address,
    pub usd: Units,
    pub nonce: u64,
    pub signature: Signature,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultDistributeAction {
    pub vault_address: Address,
    pub usd: Units,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultModifyAction {
    pub vault_address: Address,
    pub allow_deposits: Option<bool>,
    pub always_close_on_withdraw: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultTransferAction {
    pub vault_address: Address,
    pub is_deposit: bool,
    pub usd: Units,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoteEthDepositAction {
    pub user: Address,
    pub usd: Units,
    pub eth_id: EthEventId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoteEthFinalizedValidatorSetUpdateAction {
    pub validator_set: ValidatorSet,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoteEthFinalizedWithdrawalAction {
    pub user: Address,
    pub destination: Address,
    pub nonce: u64,
    pub usd: Units,
    pub eth_tx_hash: EthTxHash,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawAction3 {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: String,
    pub amount: String,
    pub time: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovProposeAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub title: String,
    pub description: String,
    pub category: GovCategory,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovVoteAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub id: Hash,
    pub choice: GovChoice,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsdClassTransferAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub amount: String,
    pub to_perp: bool,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSigAction {
    pub signature_chain_id: U256,
    pub signatures: Vec<Signature>,
    pub payload: MultiSigPayload,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConvertToMultiSigUserAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub signers: String,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveBuilderFeeAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub max_fee_rate: String,
    pub builder: Address,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartFeeTrialAction {
    pub perp_add_base_rate: String,
    pub perp_cross_base_rate: String,
    pub spot_add_base_rate: String,
    pub spot_cross_base_rate: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemBoleAction {
    pub operation: BoleOperation,
    pub token: u64,
    pub wei: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemSpotSendAction {
    pub destination: Address,
    pub token: u64,
    pub wei: Units,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployerSendToEvmForFrozenUserAction {
    pub frozen_user: Address,
    pub token: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemUsdClassTransferAction {
    pub ntl: Units,
    pub to_perp: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CWithdrawAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub wei: Units,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CDepositAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub wei: Units,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CUserModifyAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub extend_long_term_staking: bool,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvmUserModifyAction {
    pub using_big_blocks: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReserveRequestWeightAction {
    pub weight: Units,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<Address>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendAssetAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: String,
    pub source_dex: String,
    pub destination_dex: String,
    pub token: String,
    pub amount: Amount,
    pub from_sub_account: String,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemApproveBuilderFeeAction {
    pub max_fee_rate: Units,
    pub builder: Address,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemSendAssetAction {
    pub destination: Address,
    pub from_sub_account: Option<Address>,
    pub source_dex_or_spot: DexOrSpot,
    pub destination_dex_or_spot: DexOrSpot,
    pub token: TokenIndex,
    pub wei: Units,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserDexAbstractionAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub enabled: bool,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BoleAction {
    pub operation: BoleOperation,
    pub token: u64,
    pub amount: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendToEvmWithDataAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub token: String,
    pub amount: String,
    pub source_dex: String,
    pub destination_recipient: String,
    pub address_encoding: AddressEncoding,
    pub destination_chain_id: ChainId,
    pub gas_limit: Units,
    pub data: EvmBytes,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserPortfolioMarginAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub enabled: bool,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserSetAbstractionAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub abstraction: Abstraction,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSetAbstractionAction {
    pub abstraction: Abstraction,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GossipPriorityBidAction {
    pub slot_id: Units,
    pub ip: String,
    pub max_gas: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSendAssetAction {
    pub destination: String,
    pub source_dex: String,
    pub destination_dex: String,
    pub token: String,
    pub amount: Amount,
    pub from_sub_account: String,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Hip3LiquidatorTransferAction {
    pub dex: String,
    pub ntl: Units,
    pub is_deposit: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct L1ValidatorVoteBridgeDepositAction {
    pub action: VoteEthDepositAction,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StakingLinkDisableTradingUserAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub trading_user: Address,
    pub nonce: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoteL1HashAction {
    pub height: Units,
    pub l1_hash: Hash,
    pub signature: Signature,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoteAbciDigestAction {
    pub height: Units,
    pub abci_digest: Hash,
    pub signature: Signature,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrailingStopOrderAction {
    pub asset: u32,
    pub is_buy: bool,
    pub sz: String,
    pub reduce_only: bool,
    pub retracement: Retracement,
    pub activation_px: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutcomeDeployAction {
    pub venue: String,
    pub operation: OutcomeDeployOperation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CDepositAction2 {
    pub wei: Units,
}
#[derive(Serialize)]
pub struct OrderAction {
    pub orders: Vec<Order>,
    pub grouping: Grouping,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub builder: Option<Builder>,
}

#[derive(Serialize)]
pub struct TwapOrderAction {
    pub twap: Twap,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<TwapDetails>,
}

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
}

#[cfg(test)]
mod tests {
    use super::*;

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
                cancels: vec![Cancel { a: 1, o: Oid(2) }],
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
        let rows = [(Address([1; 20]), BTreeSet::from([3, 4]))];
        let request = |map| {
            serde_json::to_string(&LiquidationRequest::Cross {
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
    #[should_panic(expected = "decimal overflow")]
    fn decimals_above_the_signed_range_panic() {
        decimal(1 << 63);
    }
}
