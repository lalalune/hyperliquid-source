//! Operations that deploy and configure builder perpetuals (`perpDeploy`) and spot tokens.
//!
//! Each action has its own module, as in the target (`l1/src/action/user_outcome.rs`, `withdraw3.rs`).
//! rustc builds its codegen units from modules, so this decides what LLVM inlines.
use crate::outcome::SideMap;
use crate::payloads::{CancelAction, OrderAction};
use crate::types::{Address, DecimalString, Epoch};
use crate::unvalidated::{Unvalidated, UnvalidatedMap, UnvalidatedString, UnvalidatedVec};
use crate::vote_global::{
    AssetWire, MarginMode, MarginTableId, PerpCoin, RawMarginTable, Token, TokenName, User,
};
use serde::Deserialize;

type Coin = Unvalidated<PerpCoin>;
type Decimal = Unvalidated<DecimalString>;
type Prices = UnvalidatedMap<PerpCoin, DecimalString>;

pub use authorize_aqav2_role::*;
pub use finalize_evm_contract::*;
pub use hip3_deploy::*;
pub use spot_deploy::*;

pub mod hip3_deploy {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Hip3SchemaInput {
        pub full_name: UnvalidatedString,
        pub collateral_token: Unvalidated<Token>,
        pub oracle_updater: Option<User>,
        #[serde(default)]
        pub is_star: bool,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct RegisterAssetRequest {
        pub coin: UnvalidatedString,
        pub sz_decimals: u8,
        pub oracle_px: DecimalString,
        pub margin_table_id: Unvalidated<MarginTableId>,
        pub only_isolated: bool,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct RegisterAssetRequest2 {
        pub coin: UnvalidatedString,
        pub sz_decimals: u8,
        pub oracle_px: DecimalString,
        pub margin_table_id: Unvalidated<MarginTableId>,
        pub margin_mode: MarginMode,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Hip3DeployerFee {
        pub scale: DecimalString,
        pub growth_mode: bool,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum Hip3StarSubDeployerVariant {
        ModifyApproval,
        ModifyBackstopLiquidatorApproval,
        SetReduceOnly,
        Cancel,
        CancelAll,
        Order,
        SendAsset,
        SetOracle,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum Hip3SubDeployerActionVariant {
        RegisterAsset,
        SetOracle,
        InsertMarginTable,
        SetFeeRecipient,
        HaltTrading,
        SetMarginTableIds,
        SetOpenInterestCaps,
        SetFundingMultipliers,
        SetMarginModes,
        SetDeployerFees,
        SetFundingInterestRates,
        DisableDex,
        SetPerpAnnotation,
        MigrateDexQuoteToken,
        SetFundingClamps,
        Hip3Star(Hip3StarSubDeployerVariant),
    }

    #[derive(Deserialize)]
    pub struct SetSubDeployerInput {
        pub variant: Hip3SubDeployerActionVariant,
        pub user: User,
        pub allowed: bool,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum Hip3StarProxyOperation {
        ModifyApproval(bool),
        ModifyBackstopLiquidatorApproval(bool),
        SetReduceOnly(bool),
        Cancel(CancelAction),
        CancelAll {
            assets: Option<UnvalidatedVec<AssetWire>>,
        },
        Order(OrderAction),
        SendAsset {
            destination: User,
            amount: DecimalString,
        },
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
    pub enum Hip3StarOperation {
        Proxy(User, Hip3StarProxyOperation),
        SetOracle { oracle_pxs: Prices },
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
    pub enum Hip3DeployAction {
        RegisterAsset {
            max_gas: Option<Unvalidated<u64>>,
            asset_request: RegisterAssetRequest,
            dex: UnvalidatedString,
            schema: Option<Hip3SchemaInput>,
        },
        RegisterAsset2 {
            max_gas: Option<Unvalidated<u64>>,
            asset_request: RegisterAssetRequest2,
            dex: UnvalidatedString,
            schema: Option<Hip3SchemaInput>,
        },
        SetOracle {
            dex: UnvalidatedString,
            oracle_pxs: Prices,
            mark_pxs: UnvalidatedVec<Prices>,
            external_perp_pxs: Prices,
        },
        HaltTrading {
            coin: Coin,
            is_halted: bool,
        },
        InsertMarginTable {
            dex: UnvalidatedString,
            margin_table: RawMarginTable,
        },
        SetFeeRecipient {
            dex: UnvalidatedString,
            fee_recipient: User,
        },
        SetMarginTableIds(UnvalidatedMap<Coin, Unvalidated<MarginTableId>>),
        SetOpenInterestCaps(UnvalidatedMap<Coin, Option<u64>>),
        SetFundingMultipliers(UnvalidatedMap<Coin, Decimal>),
        SetFundingInterestRates(UnvalidatedMap<Coin, Decimal>),
        SetFundingClamps(UnvalidatedMap<Coin, Decimal>),
        SetSubDeployers {
            dex: UnvalidatedString,
            sub_deployers: UnvalidatedVec<SetSubDeployerInput>,
        },
        SetMarginModes(UnvalidatedMap<Coin, MarginMode>),
        SetDeployerFees(UnvalidatedMap<Coin, Hip3DeployerFee>),
        DisableDex(UnvalidatedString),
        SetPerpAnnotation {
            coin: Coin,
            category: UnvalidatedString,
            description: UnvalidatedString,
            display_name: Option<UnvalidatedString>,
            keywords: UnvalidatedVec<UnvalidatedString>,
        },
        MigrateDexQuoteToken {
            dex: UnvalidatedString,
            new_dex: UnvalidatedString,
            schema: Hip3SchemaInput,
        },
        Star {
            dex: UnvalidatedString,
            operation: Hip3StarOperation,
        },
    }
}

pub mod spot_deploy {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct TokenSpec {
        pub name: TokenName,
        pub sz_decimals: u8,
        pub wei_decimals: u8,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct UnvalidatedAnnotation {
        pub category: UnvalidatedString,
        pub description: UnvalidatedString,
        pub display_name: Option<UnvalidatedString>,
        pub keywords: UnvalidatedVec<UnvalidatedString>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
    pub enum SpotDeployAction {
        RegisterToken(Unvalidated<TokenSpec>),
        RegisterToken2 {
            spec: TokenSpec,
            max_gas: Unvalidated<u64>,
            full_name: Option<UnvalidatedString>,
        },
        UserGenesis {
            token: Unvalidated<Token>,
            user_and_wei: UnvalidatedVec<(User, UnvalidatedString)>,
            existing_token_and_wei: UnvalidatedVec<(Unvalidated<Token>, UnvalidatedString)>,
            blacklist_users: Option<UnvalidatedVec<(User, bool)>>,
        },
        Genesis {
            token: Unvalidated<Token>,
            max_supply: UnvalidatedString,
            #[serde(default)]
            no_hyperliquidity: bool,
        },
        RegisterSpot {
            tokens: SideMap<Unvalidated<Token>>,
        },
        RegisterHyperliquidity {
            spot: Unvalidated<u64>,
            start_px: Decimal,
            order_sz: Decimal,
            n_orders: Unvalidated<u64>,
            n_seeded_levels: Option<Unvalidated<u64>>,
        },
        RequestEvmContract {
            token: Unvalidated<Token>,
            address: Address,
            evm_extra_wei_decimals: i8,
        },
        SetFullName {
            token: Unvalidated<Token>,
            full_name: UnvalidatedString,
        },
        SetTokenAnnotation {
            token: Unvalidated<Token>,
            annotation: UnvalidatedAnnotation,
        },
        SetDeployerTradingFeeShare {
            token: Unvalidated<Token>,
            share: UnvalidatedString,
        },
        SetDeployerLabel {
            label: UnvalidatedString,
        },
        EnableFreezePrivilege {
            token: Unvalidated<Token>,
        },
        FreezeUser {
            token: Unvalidated<Token>,
            user: User,
            freeze: bool,
        },
        RevokeFreezePrivilege {
            token: Unvalidated<Token>,
        },
        EnableQuoteToken {
            token: Unvalidated<Token>,
        },
        DisableQuoteToken {
            token: Unvalidated<Token>,
        },
    }
}

pub mod finalize_evm_contract {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub enum FinalizeEvmContractInput {
        Create { nonce: Epoch },
        FirstStorageSlot,
        CustomStorageSlot,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct FinalizeEvmContractAction {
        pub token: Unvalidated<Token>,
        pub input: FinalizeEvmContractInput,
    }
}

pub mod authorize_aqav2_role {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum Aqav2Role {
        Technical,
        Treasury,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct AuthorizeAqav2RoleAction {
        pub token: Unvalidated<Token>,
        pub role: Aqav2Role,
    }
}
