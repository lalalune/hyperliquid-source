//! One struct per `Action` payload.
use crate::outcome::OutcomeDeployOperation;
use crate::types::*;
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveAgentAction3 {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub agent_address: Address,
    pub agent_name: Option<AgentName>,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchModifyAction {
    pub modifies: UnvalidatedCollection<Vec<Modify>>,
    #[serde(skip_serializing_if = "is_default")]
    pub a: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelAction {
    pub cancels: UnvalidatedCollection<Vec<Cancel>>,
    #[serde(skip_serializing_if = "is_default")]
    pub f: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelByCloidAction {
    pub cancels: UnvalidatedCollection<Vec<CancelByCloid>>,
    #[serde(skip_serializing_if = "is_default")]
    pub f: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSubAccountAction {
    pub name: Text,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVaultAction {
    pub name: Text,
    pub description: Text,
    pub initial_usd: Units,
    pub nonce: Nonce,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_usdc_fee: Option<Nonce>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvmRawTxAction {
    pub data: Unvalidated<EvmBytes>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ForceIncreaseEpochAction {
    pub validators_and_signatures: UnvalidatedCollection<L1Map<Hash, Signature>>,
    pub new_active_epoch: Epoch,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiquidateAction {
    pub user: Address,
    pub default_liquidator: Address,
    pub request: LiquidateRequest,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkStakingUserAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub is_finalize: bool,
    pub nonce: Nonce,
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
    pub assets: UnvalidatedCollection<BTreeSet<Asset>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterReferrerAction {
    pub code: Text,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterValidatorAction {
    pub validator: Hash,
    pub signature: ValidatorSignature,
    pub cold_user: Address,
    pub cold_user_signature: Signature,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleCancelAction {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<Nonce>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetDisplayNameAction {
    pub display_name: Text,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatorL1StreamAction {
    pub risk_free_rate: Text,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatorL1StatusAction {
    pub v: Option<Address>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatorL1UpdateReferenceOracleAction {
    pub oracle_pxs: UnvalidatedCollection<L1Map<String, String>>,
    pub external_perp_pxs: UnvalidatedCollection<L1Map<String, String>>,
    pub scalar_updates: ScalarUpdates,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetGlobalAction {
    pub pxs: UnvalidatedCollection<Rows>,
    pub external_perp_pxs: UnvalidatedCollection<L1Map<String, String>>,
    pub usdt_usdc_px: Option<DecimalString>,
    pub native_px: Option<DecimalString>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetReferrerAction {
    pub code: Text,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpotSendAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: Text,
    pub token: Text,
    pub amount: Amount,
    pub time: Nonce,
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
    pub name: Option<Text>,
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
    pub token: Text,
    pub amount: Text,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenDelegateAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub validator: Address,
    pub wei: Units,
    pub is_undelegate: bool,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TwapCancelAction {
    pub a: Asset,
    pub t: Units,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateIsolatedMarginAction {
    pub asset: Asset,
    pub is_buy: bool,
    pub ntli: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TopUpStrictIsolatedMarginAction {
    pub asset: Asset,
    pub leverage: Text,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateUserLeverageAction {
    pub asset: Asset,
    pub is_cross: bool,
    pub leverage: Leverage,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsdSendAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: Text,
    pub amount: Text,
    pub time: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatorSignWithdrawalAction {
    pub user: Address,
    pub destination: Address,
    pub usd: Units,
    pub nonce: Nonce,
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
    pub nonce: Nonce,
    pub usd: Units,
    pub eth_tx_hash: EthTxHash,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawAction3 {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: Text,
    pub amount: Text,
    pub time: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovProposeAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub title: Text,
    pub description: Text,
    pub category: GovCategory,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovVoteAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub id: Hash,
    pub choice: GovChoice,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsdClassTransferAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub amount: Text,
    pub to_perp: bool,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSigAction {
    pub signature_chain_id: U256,
    pub signatures: UnvalidatedCollection<Vec<Signature>>,
    pub payload: MultiSigPayload,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConvertToMultiSigUserAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub signers: Text,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveBuilderFeeAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub max_fee_rate: Text,
    pub builder: Address,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartFeeTrialAction {
    pub perp_add_base_rate: Text,
    pub perp_cross_base_rate: Text,
    pub spot_add_base_rate: Text,
    pub spot_cross_base_rate: Text,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemBoleAction {
    pub operation: BoleOperation,
    pub token: Nonce,
    pub wei: Option<Nonce>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemSpotSendAction {
    pub destination: Address,
    pub token: Nonce,
    pub wei: Units,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployerSendToEvmForFrozenUserAction {
    pub frozen_user: Address,
    pub token: Nonce,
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
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CDepositAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub wei: Units,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CUserModifyAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub extend_long_term_staking: bool,
    pub nonce: Nonce,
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
    pub destination: Text,
    pub source_dex: Text,
    pub destination_dex: Text,
    pub token: Text,
    pub amount: Amount,
    pub from_sub_account: Text,
    pub nonce: Nonce,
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
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BoleAction {
    pub operation: BoleOperation,
    pub token: Nonce,
    pub amount: Option<Text>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendToEvmWithDataAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub token: Text,
    pub amount: Text,
    pub source_dex: Text,
    pub destination_recipient: Text,
    pub address_encoding: AddressEncoding,
    pub destination_chain_id: ChainId,
    pub gas_limit: Units,
    pub data: EvmBytes,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserPortfolioMarginAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub enabled: bool,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserSetAbstractionAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub abstraction: Abstraction,
    pub nonce: Nonce,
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
    pub ip: Text,
    pub max_gas: Option<Nonce>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSendAssetAction {
    pub destination: Text,
    pub source_dex: Text,
    pub destination_dex: Text,
    pub token: Text,
    pub amount: Amount,
    pub from_sub_account: Text,
    pub nonce: Nonce,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Hip3LiquidatorTransferAction {
    pub dex: Text,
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
    pub nonce: Nonce,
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
    pub asset: Asset,
    pub is_buy: bool,
    pub sz: Text,
    pub reduce_only: bool,
    pub retracement: RetracementWire,
    pub activation_px: Option<Text>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutcomeDeployAction {
    pub venue: Text,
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
