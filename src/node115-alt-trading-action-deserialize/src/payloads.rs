//! One struct per `Action` payload.
//!
//! Each action has its own module, as in the target (`l1/src/action/user_outcome.rs`, `withdraw3.rs`).
//! rustc builds its codegen units from modules, so this decides what LLVM inlines.
use crate::outcome::OutcomeDeployOperation;
use crate::types::*;
use serde::Deserialize;
use std::collections::BTreeSet;

pub use agent_send_asset::*;
pub use agent_set_abstraction::*;
pub use approve_agent3::*;
pub use approve_builder_fee::*;
pub use batch_modify::*;
pub use bole::*;
pub use cancel::*;
pub use cancel_by_cloid::*;
pub use cdeposit::*;
pub use cdeposit2::*;
pub use convert_to_multi_sig_user::*;
pub use create_sub_account::*;
pub use create_vault::*;
pub use cuser_modify::*;
pub use cwithdraw::*;
pub use deployer_send_to_evm_for_frozen_user::*;
pub use evm_raw_tx::*;
pub use evm_user_modify::*;
pub use force_increase_epoch::*;
pub use gossip_priority_bid::*;
pub use gov_propose::*;
pub use gov_vote::*;
pub use hip3_liquidator_transfer::*;
pub use l1_validator_vote_bridge_deposit::*;
pub use link_staking_user::*;
pub use liquidate::*;
pub use modify::*;
pub use multi_sig::*;
pub use net_child_vault_positions::*;
pub use order::*;
pub use outcome_deploy::*;
pub use register_referrer::*;
pub use register_validator::*;
pub use reserve_request_weight::*;
pub use schedule_cancel::*;
pub use send_asset::*;
pub use send_to_evm_with_data::*;
pub use set_display_name::*;
pub use set_global::*;
pub use set_referrer::*;
pub use sign_validator_set_update::*;
pub use spot_send::*;
pub use staking_link_disable_trading_user::*;
pub use start_fee_trial::*;
pub use sub_account_modify::*;
pub use sub_account_spot_transfer::*;
pub use sub_account_transfer::*;
pub use system_approve_builder_fee::*;
pub use system_bole::*;
pub use system_send_asset::*;
pub use system_spot_send::*;
pub use system_usd_class_transfer::*;
pub use token_delegate::*;
pub use top_up_strict_isolated_margin::*;
pub use trailing_stop_order::*;
pub use twap_cancel::*;
pub use twap_order::*;
pub use update_isolated_margin::*;
pub use update_user_leverage::*;
pub use usd_class_transfer::*;
pub use usd_send::*;
pub use user_dex_abstraction::*;
pub use user_portfolio_margin::*;
pub use user_set_abstraction::*;
pub use validator_l1_status::*;
pub use validator_l1_stream::*;
pub use validator_l1_update_reference_oracle::*;
pub use validator_sign_withdrawal::*;
pub use vault_distribute::*;
pub use vault_modify::*;
pub use vault_transfer::*;
pub use vote_abci_digest::*;
pub use vote_eth_deposit::*;
pub use vote_eth_finalized_validator_set_update::*;
pub use vote_eth_finalized_withdrawal::*;
pub use vote_l1_hash::*;
pub use withdraw3::*;

pub mod approve_agent3 {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ApproveAgentAction3 {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub agent_address: Address,
        pub agent_name: Option<AgentName>,
        pub nonce: Nonce,
    }
}

pub mod batch_modify {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct BatchModifyAction {
        pub modifies: UnvalidatedCollection<Vec<ModifyWire>>,
        #[serde(default)]
        pub a: bool,
    }
}

pub mod cancel {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct CancelAction {
        pub cancels: UnvalidatedCollection<Vec<Cancel>>,
        #[serde(default)]
        pub f: bool,
    }
}

pub mod cancel_by_cloid {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct CancelByCloidAction {
        pub cancels: UnvalidatedCollection<Vec<CancelByCloid>>,
        #[serde(default)]
        pub f: bool,
    }
}

pub mod create_sub_account {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct CreateSubAccountAction {
        pub name: UnvalidatedString,
    }
}

pub mod create_vault {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct CreateVaultAction {
        pub name: UnvalidatedString,
        pub description: UnvalidatedString,
        pub initial_usd: Units,
        pub nonce: Nonce,
        pub max_usdc_fee: Option<u64>,
    }
}

pub mod evm_raw_tx {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct EvmRawTxAction {
        pub data: Unvalidated<EvmBytes>,
    }
}

pub mod force_increase_epoch {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ForceIncreaseEpochAction {
        pub validators_and_signatures: UnvalidatedCollection<L1Map<Hash, Signature>>,
        pub new_active_epoch: Epoch,
        pub nonce: Nonce,
    }
}

pub mod liquidate {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct LiquidateAction {
        pub user: Address,
        pub default_liquidator: Address,
        pub request: LiquidateRequest,
    }
}

pub mod link_staking_user {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct LinkStakingUserAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub user: Address,
        pub is_finalize: bool,
        pub nonce: Nonce,
    }
}

pub mod modify {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ModifyAction {
        pub oid: OidOrCloid,
        pub order: Order,
        #[serde(default)]
        pub a: bool,
    }
}

pub mod net_child_vault_positions {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct NetChildVaultPositionsAction {
        pub child_vault_addresses: BTreeSet<Address>,
        pub assets: UnvalidatedCollection<BTreeSet<Asset>>,
    }
}

pub mod register_referrer {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct RegisterReferrerAction {
        pub code: UnvalidatedString,
    }
}

pub mod register_validator {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct RegisterValidatorAction {
        pub validator: Hash,
        pub signature: ValidatorSignature,
        pub cold_user: Address,
        pub cold_user_signature: Signature,
        pub nonce: Nonce,
    }
}

pub mod schedule_cancel {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ScheduleCancelAction {
        pub time: Option<Nonce>,
    }
}

pub mod set_display_name {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SetDisplayNameAction {
        pub display_name: UnvalidatedString,
    }
}

pub mod validator_l1_stream {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ValidatorL1StreamAction {
        pub risk_free_rate: UnvalidatedString,
    }
}

pub mod validator_l1_status {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ValidatorL1StatusAction {
        pub v: Option<Address>,
    }
}

pub mod validator_l1_update_reference_oracle {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ValidatorL1UpdateReferenceOracleAction {
        pub oracle_pxs: UnvalidatedCollection<L1Map<String, String>>,
        pub external_perp_pxs: UnvalidatedCollection<L1Map<String, String>>,
        pub scalar_updates: ScalarUpdates,
    }
}

pub mod set_global {
    use super::*;

    /// Prices of one asset.
    #[derive(Deserialize)]
    pub struct SetGlobalOracleKindMap(pub (Option<DecimalString>, Option<DecimalString>));

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SetGlobalAction {
        pub pxs: UnvalidatedCollection<Vec<SetGlobalOracleKindMap>>,
        pub external_perp_pxs: UnvalidatedCollection<L1Map<String, String>>,
        pub usdt_usdc_px: Option<DecimalString>,
        pub native_px: Option<DecimalString>,
    }
}

pub mod set_referrer {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SetReferrerAction {
        pub code: UnvalidatedString,
    }
}

pub mod spot_send {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SpotSendAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub destination: UnvalidatedString,
        pub token: UnvalidatedString,
        pub amount: Amount,
        pub time: Nonce,
    }
}

pub mod sign_validator_set_update {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SignValidatorSetUpdateAction {
        pub validator_set: BridgeValidatorSet,
        pub signature: Signature,
    }
}

pub mod sub_account_modify {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SubAccountModifyAction {
        pub sub_account_user: Address,
        pub name: Option<UnvalidatedString>,
    }
}

pub mod sub_account_transfer {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SubAccountTransferAction {
        pub sub_account_user: Address,
        pub is_deposit: bool,
        pub usd: Units,
    }
}

pub mod sub_account_spot_transfer {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SubAccountSpotTransferAction {
        pub sub_account_user: Address,
        pub is_deposit: bool,
        pub token: UnvalidatedString,
        pub amount: UnvalidatedString,
    }
}

pub mod token_delegate {
    use super::*;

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
}

pub mod twap_cancel {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct TwapCancelAction {
        #[serde(alias = "asset")]
        pub a: Asset,
        #[serde(alias = "twapId")]
        pub t: Units,
    }
}

pub mod update_isolated_margin {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct UpdateIsolatedMarginAction {
        pub asset: Asset,
        pub is_buy: bool,
        pub ntli: Plain<i64>,
    }
}

pub mod top_up_strict_isolated_margin {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct TopUpStrictIsolatedMarginAction {
        pub asset: Asset,
        pub leverage: UnvalidatedString,
    }
}

pub mod update_user_leverage {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct UpdateUserLeverageAction {
        pub asset: Asset,
        pub is_cross: bool,
        pub leverage: Leverage,
    }
}

pub mod usd_send {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct UsdSendAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub destination: UnvalidatedString,
        pub amount: UnvalidatedString,
        pub time: Nonce,
    }
}

pub mod validator_sign_withdrawal {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ValidatorSignWithdrawalAction {
        pub user: Address,
        pub destination: Address,
        pub usd: Units,
        pub nonce: Nonce,
        pub signature: Signature,
    }
}

pub mod vault_distribute {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct VaultDistributeAction {
        pub vault_address: Address,
        pub usd: Units,
    }
}

pub mod vault_modify {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct VaultModifyAction {
        pub vault_address: Address,
        pub allow_deposits: Option<bool>,
        pub always_close_on_withdraw: Option<bool>,
    }
}

pub mod vault_transfer {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct VaultTransferAction {
        pub vault_address: Address,
        pub is_deposit: bool,
        pub usd: Units,
    }
}

pub mod vote_eth_deposit {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct VoteEthDepositAction {
        pub user: Address,
        pub usd: Units,
        pub eth_id: EthEventId,
    }
}

pub mod vote_eth_finalized_validator_set_update {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct VoteEthFinalizedValidatorSetUpdateAction {
        pub validator_set: BridgeValidatorSet,
    }
}

pub mod vote_eth_finalized_withdrawal {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct VoteEthFinalizedWithdrawalAction {
        pub user: Address,
        pub destination: Address,
        pub nonce: Nonce,
        pub usd: Units,
        pub eth_tx_hash: EthTxHash,
    }
}

pub mod withdraw3 {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct WithdrawAction3 {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub destination: UnvalidatedString,
        pub amount: UnvalidatedString,
        pub time: Nonce,
    }
}

pub mod gov_propose {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct GovProposeAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub title: UnvalidatedString,
        pub description: UnvalidatedString,
        pub category: GovCategory,
        pub nonce: Nonce,
    }
}

pub mod gov_vote {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct GovVoteAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub id: Hash,
        pub choice: GovChoice,
        pub nonce: Nonce,
    }
}

pub mod usd_class_transfer {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct UsdClassTransferAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub amount: UnvalidatedString,
        pub to_perp: bool,
        pub nonce: Nonce,
    }
}

pub mod multi_sig {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct MultiSigAction {
        pub signature_chain_id: U256,
        pub signatures: UnvalidatedCollection<Vec<Signature>>,
        pub payload: MultiSigPayload,
    }
}

pub mod convert_to_multi_sig_user {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ConvertToMultiSigUserAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub signers: UnvalidatedString,
        pub nonce: Nonce,
    }
}

pub mod approve_builder_fee {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ApproveBuilderFeeAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub max_fee_rate: UnvalidatedString,
        pub builder: Address,
        pub nonce: Nonce,
    }
}

pub mod start_fee_trial {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct StartFeeTrialAction {
        pub perp_add_base_rate: UnvalidatedString,
        pub perp_cross_base_rate: UnvalidatedString,
        pub spot_add_base_rate: UnvalidatedString,
        pub spot_cross_base_rate: UnvalidatedString,
    }
}

pub mod system_bole {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SystemBoleAction {
        pub operation: BoleOperation,
        pub token: Nonce,
        pub wei: Option<Nonce>,
    }
}

pub mod system_spot_send {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SystemSpotSendAction {
        pub destination: Address,
        pub token: Nonce,
        pub wei: Units,
    }
}

pub mod deployer_send_to_evm_for_frozen_user {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct DeployerSendToEvmForFrozenUserAction {
        pub frozen_user: Address,
        pub token: Nonce,
    }
}

pub mod system_usd_class_transfer {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SystemUsdClassTransferAction {
        pub ntl: Units,
        pub to_perp: bool,
    }
}

pub mod cwithdraw {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct CWithdrawAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub wei: Units,
        pub nonce: Nonce,
    }
}

pub mod cdeposit {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct CDepositAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub wei: Units,
        pub nonce: Nonce,
    }
}

pub mod cuser_modify {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct CUserModifyAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub extend_long_term_staking: bool,
        pub nonce: Nonce,
    }
}

pub mod evm_user_modify {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct EvmUserModifyAction {
        pub using_big_blocks: Option<bool>,
    }
}

pub mod reserve_request_weight {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ReserveRequestWeightAction {
        pub weight: Units,
        pub destination: Option<Address>,
    }
}

pub mod send_asset {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SendAssetAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub destination: UnvalidatedString,
        pub source_dex: UnvalidatedString,
        pub destination_dex: UnvalidatedString,
        pub token: UnvalidatedString,
        pub amount: Amount,
        pub from_sub_account: UnvalidatedString,
        pub nonce: Nonce,
    }
}

pub mod system_approve_builder_fee {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SystemApproveBuilderFeeAction {
        pub max_fee_rate: Units,
        pub builder: Address,
    }
}

pub mod system_send_asset {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SystemSendAssetAction {
        pub destination: Address,
        pub from_sub_account: Option<Address>,
        pub source_dex_or_spot: Option<Index>,
        pub destination_dex_or_spot: Option<Index>,
        pub token: TokenNumber,
        pub wei: Units,
    }
}

pub mod user_dex_abstraction {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct UserDexAbstractionAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub user: Address,
        pub enabled: bool,
        pub nonce: Nonce,
    }
}

pub mod bole {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct BoleAction {
        pub operation: BoleOperation,
        pub token: Nonce,
        pub amount: Option<UnvalidatedString>,
    }
}

pub mod send_to_evm_with_data {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct SendToEvmWithDataAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub token: UnvalidatedString,
        pub amount: UnvalidatedString,
        pub source_dex: UnvalidatedString,
        pub destination_recipient: UnvalidatedString,
        pub address_encoding: AddressEncoding,
        pub destination_chain_id: ChainId,
        pub gas_limit: Units,
        pub data: EvmBytes,
        pub nonce: Nonce,
    }
}

pub mod user_portfolio_margin {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct UserPortfolioMarginAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub user: Address,
        pub enabled: bool,
        pub nonce: Nonce,
    }
}

pub mod user_set_abstraction {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct UserSetAbstractionAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub user: Address,
        pub abstraction: Abstraction,
        pub nonce: Nonce,
    }
}

pub mod agent_set_abstraction {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct AgentSetAbstractionAction {
        pub abstraction: Abstraction,
    }
}

pub mod gossip_priority_bid {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct GossipPriorityBidAction {
        pub slot_id: Units,
        pub ip: UnvalidatedString,
        pub max_gas: Option<Nonce>,
    }
}

pub mod agent_send_asset {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct AgentSendAssetAction {
        pub destination: UnvalidatedString,
        pub source_dex: UnvalidatedString,
        pub destination_dex: UnvalidatedString,
        pub token: UnvalidatedString,
        pub amount: Amount,
        pub from_sub_account: UnvalidatedString,
        pub nonce: Nonce,
    }
}

pub mod hip3_liquidator_transfer {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct Hip3LiquidatorTransferAction {
        pub dex: UnvalidatedString,
        pub ntl: Units,
        pub is_deposit: bool,
    }
}

pub mod l1_validator_vote_bridge_deposit {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct L1ValidatorVoteBridgeDepositAction {
        pub action: VoteEthDepositAction,
    }
}

pub mod staking_link_disable_trading_user {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct StakingLinkDisableTradingUserAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Chain,
        pub trading_user: Address,
        pub nonce: Nonce,
    }
}

pub mod vote_l1_hash {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct VoteL1HashAction {
        pub height: Units,
        pub l1_hash: Hash,
        pub signature: Signature,
    }
}

pub mod vote_abci_digest {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct VoteAbciDigestAction {
        pub height: Units,
        pub abci_digest: Hash,
        pub signature: Signature,
    }
}

pub mod trailing_stop_order {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct TrailingStopOrderAction {
        pub asset: Asset,
        pub is_buy: bool,
        pub sz: UnvalidatedString,
        pub reduce_only: bool,
        pub retracement: RetracementWire,
        pub activation_px: Option<UnvalidatedString>,
    }
}

pub mod outcome_deploy {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct OutcomeDeployAction {
        pub venue: UnvalidatedString,
        pub operation: OutcomeDeployOperation,
    }
}

pub mod cdeposit2 {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct CDepositAction2 {
        pub wei: Units,
    }
}

pub mod order {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct OrderAction {
        pub orders: Vec<Order>,
        pub grouping: GroupingSerde,
        pub builder: Option<OrderBuilderInfo>,
    }
}

pub mod twap_order {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct TwapOrderAction {
        pub twap: Twap,
        pub details: Option<TwapDetailsWire>,
    }
}
