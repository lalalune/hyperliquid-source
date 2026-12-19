//! One struct per `Action` payload.
use crate::outcome::OutcomeDeployOperation;
use crate::types::*;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveAgentAction3 {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub agent_address: Address,
    pub agent_name: Option<AgentName>,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BatchModifyAction {
    pub modifies: UnvalidatedVec<ModifyWire>,
    #[serde(default)]
    pub a: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelAction {
    pub cancels: UnvalidatedVec<Cancel>,
    #[serde(default)]
    pub f: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelByCloidAction {
    pub cancels: UnvalidatedVec<CancelByCloid>,
    #[serde(default)]
    pub f: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSubAccountAction {
    pub name: Text,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateVaultAction {
    pub name: Text,
    pub description: Text,
    pub initial_usd: Units,
    pub nonce: Nonce,
    pub max_usdc_fee: Option<Units>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvmRawTxAction {
    pub data: RawTx,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ForceIncreaseEpochAction {
    pub validators_and_signatures: UnvalidatedMap<Hash, Signature>,
    pub new_active_epoch: NewEpoch,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LiquidateAction {
    pub user: crate::vote::User,
    pub default_liquidator: crate::vote::User,
    pub request: LiquidateRequest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkStakingUserAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub is_finalize: bool,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModifyAction {
    pub oid: OrderId,
    pub order: Order,
    #[serde(default)]
    pub a: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetChildVaultPositionsAction {
    pub child_vault_addresses: UnvalidatedSet<Address>,
    pub assets: UnvalidatedSet<Asset>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterReferrerAction {
    pub code: Text,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterValidatorAction {
    pub validator: Hash,
    pub signature: ValidatorSignature,
    pub cold_user: Address,
    pub cold_user_signature: Signature,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScheduleCancelAction {
    #[serde(default)]
    pub time: Option<Nonce>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetDisplayNameAction {
    pub display_name: Text,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidatorL1StreamAction {
    pub risk_free_rate: Text,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidatorL1StatusAction {
    pub v: Option<StatusAddress>,
}

/// The status address is read with no newtype layer: a transparent wrapper over the 20 bytes.
#[derive(Deserialize)]
#[serde(transparent)]
pub struct StatusAddress(pub crate::types::H160);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidatorL1UpdateReferenceOracleAction {
    pub oracle_pxs: UnvalidatedMap<String, String>,
    pub external_perp_pxs: UnvalidatedMap<String, String>,
    pub scalar_updates: ScalarUpdates,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetGlobalAction {
    pub pxs: UnvalidatedVec<L1Map<Text, Str>>,
    pub external_perp_pxs: UnvalidatedMap<Text, Str>,
    pub usdt_usdc_px: Option<Str>,
    pub native_px: Option<Str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetReferrerAction {
    pub code: Text,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpotSendAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: Text,
    pub token: Text,
    pub amount: Amount,
    pub time: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignValidatorSetUpdateAction {
    pub validator_set: Unvalidated<BridgeValidatorSet>,
    pub signature: Signature,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubAccountModifyAction {
    pub sub_account_user: Address,
    pub name: Option<Text>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubAccountTransferAction {
    pub sub_account_user: Address,
    pub is_deposit: bool,
    pub usd: Units,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubAccountSpotTransferAction {
    pub sub_account_user: Address,
    pub is_deposit: bool,
    pub token: Text,
    pub amount: Text,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenDelegateAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub validator: Address,
    pub wei: Units,
    pub is_undelegate: bool,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TwapCancelAction {
    #[serde(alias = "asset")]
    pub a: Asset,
    #[serde(alias = "twapId")]
    pub t: Units,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateIsolatedMarginAction {
    pub asset: Asset,
    pub is_buy: bool,
    pub ntli: SignedUnits,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TopUpStrictIsolatedMarginAction {
    pub asset: Asset,
    pub leverage: Text,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateUserLeverageAction {
    pub asset: Asset,
    pub is_cross: bool,
    pub leverage: Leverage,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UsdSendAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: Text,
    pub amount: Text,
    pub time: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidatorSignWithdrawalAction {
    pub user: Address,
    pub destination: Address,
    pub usd: Units,
    pub nonce: Nonce,
    pub signature: Signature,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultDistributeAction {
    pub vault_address: Address,
    pub usd: Units,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultModifyAction {
    pub vault_address: Address,
    pub allow_deposits: Option<bool>,
    pub always_close_on_withdraw: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultTransferAction {
    pub vault_address: Address,
    pub is_deposit: bool,
    pub usd: Units,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VoteEthDepositAction {
    pub user: Address,
    pub usd: Units,
    pub eth_id: EthEventId,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VoteEthFinalizedValidatorSetUpdateAction {
    pub validator_set: Unvalidated<BridgeValidatorSet>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VoteEthFinalizedWithdrawalAction {
    pub user: Address,
    pub destination: Address,
    pub nonce: Nonce,
    pub usd: Units,
    pub eth_tx_hash: H256,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WithdrawAction3 {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: Text,
    pub amount: Text,
    pub time: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GovProposeAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub title: Text,
    pub description: Text,
    pub category: GovCategory,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GovVoteAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub id: Hash,
    pub choice: GovChoice,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UsdClassTransferAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub amount: Text,
    pub to_perp: bool,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MultiSigAction {
    pub signature_chain_id: U256,
    pub signatures: UnvalidatedVec<Signature>,
    pub payload: MultiSigPayload,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConvertToMultiSigUserAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub signers: Text,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveBuilderFeeAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub max_fee_rate: Text,
    pub builder: Address,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartFeeTrialAction {
    pub perp_add_base_rate: Text,
    pub perp_cross_base_rate: Text,
    pub spot_add_base_rate: Text,
    pub spot_cross_base_rate: Text,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemBoleAction {
    pub operation: BoleOperation,
    pub token: Token,
    pub wei: Option<Nonce>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemSpotSendAction {
    pub destination: Address,
    pub token: Token,
    pub wei: Units,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeployerSendToEvmForFrozenUserAction {
    pub frozen_user: Address,
    pub token: Token,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemUsdClassTransferAction {
    pub ntl: Units,
    pub to_perp: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CWithdrawAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub wei: Units,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CDepositAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub wei: Units,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CUserModifyAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub extend_long_term_staking: bool,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvmUserModifyAction {
    pub using_big_blocks: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReserveRequestWeightAction {
    pub weight: Units,
    #[serde(default)]
    pub destination: Option<Address>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemApproveBuilderFeeAction {
    pub max_fee_rate: Units,
    pub builder: Address,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemSendAssetAction {
    pub destination: Address,
    pub from_sub_account: Option<Address>,
    pub source_dex_or_spot: Option<Index>,
    pub destination_dex_or_spot: Option<Index>,
    pub token: Token,
    pub wei: Units,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserDexAbstractionAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub enabled: bool,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BoleAction {
    pub operation: BoleOperation,
    pub token: Token,
    pub amount: Option<Text>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendToEvmWithDataAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub token: Text,
    pub amount: Amount,
    pub source_dex: Text,
    pub destination_recipient: Text,
    pub address_encoding: AddressEncoding,
    pub destination_chain_id: ChainId,
    pub gas_limit: Units,
    pub data: CallData,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserPortfolioMarginAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub enabled: bool,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserSetAbstractionAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub abstraction: Abstraction,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentSetAbstractionAction {
    pub abstraction: Abstraction,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GossipPriorityBidAction {
    pub slot_id: Units,
    pub ip: Text,
    pub max_gas: Option<Nonce>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentSendAssetAction {
    pub destination: Text,
    pub source_dex: Text,
    pub destination_dex: Text,
    pub token: Text,
    pub amount: Amount,
    pub from_sub_account: Text,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Hip3LiquidatorTransferAction {
    pub dex: Text,
    pub ntl: Units,
    pub is_deposit: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct L1ValidatorVoteBridgeDepositAction {
    pub action: VoteEthDepositAction,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StakingLinkDisableTradingUserAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub trading_user: Address,
    pub nonce: Nonce,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VoteL1HashAction {
    pub height: Units,
    pub l1_hash: Hash,
    pub signature: Signature,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VoteAbciDigestAction {
    pub height: Units,
    pub abci_digest: Hash,
    pub signature: Signature,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrailingStopOrderAction {
    pub asset: Asset,
    pub is_buy: bool,
    pub sz: Text,
    pub reduce_only: bool,
    pub retracement: RetracementWire,
    pub activation_px: Option<Text>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutcomeDeployAction {
    pub venue: Text,
    pub operation: OutcomeDeployOperation,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CDepositAction2 {
    pub wei: Units,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderAction {
    pub orders: Vec<Order>,
    pub grouping: Grouping,
    pub builder: Option<OrderBuilderInfo>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwapOrderAction {
    pub twap: Twap,
    pub details: Option<TwapDetailsWire>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TestnetReassessFeesAction {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeverageLimitAction { pub limit: LeverageLimit }
#[derive(Deserialize)]
pub struct ClaimRewardsAction;
#[derive(Deserialize)]
pub struct NoopAction;
#[derive(Deserialize)]
pub struct AgentEnableDexAbstractionAction;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum FinalizeEvmContractInput { Create { nonce: ContractNonce }, FirstStorageSlot, CustomStorageSlot }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FinalizeEvmContractAction { pub token: Token, pub input: FinalizeEvmContractInput }
/// Two roles; their names are stand-ins.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Aqav2Role { First, Second }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizeAqav2RoleAction { pub token: Token, pub role: Aqav2Role }
