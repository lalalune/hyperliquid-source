//! Deployment operations on perpetual and spot markets.
use crate::types::*;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MarginMode { Normal, NoCross, StrictIsolated }

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTier { pub lower_bound: TierBound, pub max_leverage: Unvalidated<MaxLeverage> }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTable { pub description: Text, pub margin_tiers: UnvalidatedVec<RawMarginTier> }

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hip3SchemaInput {
    pub full_name: Text,
    pub collateral_token: Token,
    pub oracle_updater: Option<Address>,
    #[serde(default)]
    pub is_star: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterAssetRequest { pub coin: Text, pub sz_decimals: u8, pub oracle_px: Str, pub margin_table_id: MarginTableId, pub only_isolated: bool }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterAssetRequest2 { pub coin: Text, pub sz_decimals: u8, pub oracle_px: Str, pub margin_table_id: MarginTableId, pub margin_mode: MarginMode }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnvalidatedHip3DeployerFee { pub scale: Str, pub growth_mode: bool }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StarPermission { ModifyApproval, ModifyBackstopLiquidatorApproval, SetReduceOnly, Cancel, CancelAll, Order, SendAsset, SetOracle }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Permission {
    RegisterAsset, SetOracle, InsertMarginTable, SetFeeRecipient, HaltTrading, SetMarginTableIds, SetOpenInterestCaps,
    SetFundingMultipliers, SetMarginModes, SetDeployerFees, SetFundingInterestRates, DisableDex, SetPerpAnnotation,
    MigrateDexQuoteToken, SetFundingClamps, Hip3Star(StarPermission),
}
#[derive(Deserialize)]
pub struct SetSubDeployerInput<P> { pub variant: P, pub user: Address, pub allowed: bool }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum StarAction {
    ModifyApproval(bool),
    ModifyBackstopLiquidatorApproval(bool),
    SetReduceOnly(bool),
    Cancel(crate::payloads::CancelAction),
    CancelAll { assets: Option<UnvalidatedVec<Asset>> },
    Order(crate::payloads::OrderAction),
    SendAsset { destination: crate::vote::User, amount: Str },
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum StarOperation { Proxy(Address, StarAction), SetOracle { oracle_pxs: UnvalidatedMap<Text, Str> } }

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum PerpDeployAction {
    RegisterAsset { max_gas: Option<Units>, asset_request: RegisterAssetRequest, dex: Text, schema: Option<Hip3SchemaInput> },
    RegisterAsset2 { max_gas: Option<Units>, asset_request: RegisterAssetRequest2, dex: Text, schema: Option<Hip3SchemaInput> },
    SetOracle { dex: Text, oracle_pxs: UnvalidatedMap<Text, Str>, mark_pxs: UnvalidatedVec<L1Map<Text, Str>>, external_perp_pxs: UnvalidatedMap<Text, Str> },
    HaltTrading { coin: Str, is_halted: bool },
    InsertMarginTable { dex: Text, margin_table: RawMarginTable },
    SetFeeRecipient { dex: Text, fee_recipient: Address },
    SetMarginTableIds(UnvalidatedMap<PerpCoin, MarginTableId>),
    SetOpenInterestCaps(UnvalidatedMap<PerpCoin, Option<Units>>),
    SetFundingMultipliers(UnvalidatedMap<PerpCoin, Str>),
    SetFundingInterestRates(UnvalidatedMap<PerpCoin, Str>),
    SetFundingClamps(UnvalidatedMap<PerpCoin, Str>),
    SetSubDeployers { dex: Text, sub_deployers: UnvalidatedVec<SetSubDeployerInput<Permission>> },
    SetMarginModes(UnvalidatedMap<PerpCoin, MarginMode>),
    SetDeployerFees(UnvalidatedMap<PerpCoin, UnvalidatedHip3DeployerFee>),
    DisableDex(Text),
    SetPerpAnnotation { coin: Str, category: Text, description: Text, #[serde(default)] display_name: Option<Text>, #[serde(default)] keywords: UnvalidatedVec<Text> },
    MigrateDexQuoteToken { dex: Text, new_dex: Text, schema: Hip3SchemaInput },
    Star { dex: Text, operation: StarOperation },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenSpec { pub name: TokenName, pub sz_decimals: u8, pub wei_decimals: u8 }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnvalidatedAnnotation { pub category: Text, pub description: Text, pub display_name: Option<Text>, pub keywords: UnvalidatedVec<Text> }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum SpotDeployAction {
    RegisterToken(TokenSpec),
    RegisterToken2 { spec: Unvalidated<TokenSpec>, max_gas: Units, #[serde(default)] full_name: Option<Text> },
    UserGenesis {
        token: Unvalidated<Token>,
        user_and_wei: UnvalidatedVec<(crate::vote::User, Text)>,
        existing_token_and_wei: UnvalidatedVec<(Unvalidated<Token>, Text)>,
        #[serde(default)]
        blacklist_users: Option<UnvalidatedVec<(crate::vote::User, bool)>>,
    },
    Genesis { token: Unvalidated<Token>, max_supply: Text, #[serde(default)] no_hyperliquidity: bool },
    RegisterSpot { tokens: SideMap<Unvalidated<Token>> },
    RegisterHyperliquidity { spot: SpotIndex, start_px: Str, order_sz: Str, n_orders: Units, #[serde(default)] n_seeded_levels: Option<Index> },
    RequestEvmContract { token: Unvalidated<Token>, address: Address, evm_extra_wei_decimals: i8 },
    SetFullName { token: Unvalidated<Token>, full_name: Text },
    SetTokenAnnotation { token: Unvalidated<Token>, annotation: UnvalidatedAnnotation },
    SetDeployerTradingFeeShare { token: Unvalidated<Token>, share: Str },
    SetDeployerLabel { label: Text },
    EnableFreezePrivilege { token: Unvalidated<Token> },
    FreezeUser { token: Unvalidated<Token>, user: Address, freeze: bool },
    RevokeFreezePrivilege { token: Unvalidated<Token> },
    EnableQuoteToken { token: Unvalidated<Token> },
    DisableQuoteToken { token: Unvalidated<Token> },
}
