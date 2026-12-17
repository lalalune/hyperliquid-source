#![forbid(unsafe_code)]
#![allow(dead_code)]

use serde::Deserialize;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time12(pub [u8; 12]);

pub mod rodata_consts {
    use super::Time12;
    pub static MAX_PERPS: [usize; 4] = [15, 100, 100, 150];
    pub static DEFAULT_TIME: Time12 = Time12([0x1a, 0x40, 0xf6, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    #[inline(never)]
    pub fn read_max_perps(chain: usize) -> usize {
        MAX_PERPS[chain & 3]
    }

    #[inline(never)]
    pub fn read_default_time() -> &'static Time12 {
        &DEFAULT_TIME
    }
}

#[derive(Deserialize)]
pub enum DexKind {
    Main,
    Hip3,
}

#[derive(Deserialize)]
pub enum DisabledState {
    Na,
    UserDisabled,
    ValidatorDisabled,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Hip3Star {
    ModifyApproval,
    ModifyBackstopLiquidatorApproval,
    SetReduceOnly,
    Cancel,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PerpDeployAction {
    RegisterAsset,
    RegisterAsset2,
    SetOracle,
    HaltTrading,
    InsertMarginTable,
    SetFeeRecipient,
    SetMarginTableIds,
    SetOpenInterestCaps,
    SetFundingMultipliers,
    SetFundingInterestRates,
    SetFundingClamps,
    SetSubDeployers,
    SetMarginModes,
    SetDeployerFees,
    DisableDex,
    SetPerpAnnotation,
    MigrateDexQuoteToken,
    Star,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterPerpAsset {
    pub coin: String,
    pub sz_decimals: u8,
    pub oracle_px: String,
    pub margin_table_id: u32,
    pub only_isolated: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterPerpAsset2 {
    pub coin: String,
    pub sz_decimals: u8,
    pub oracle_px: String,
    pub margin_table_id: u32,
    pub margin_mode: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OutcomeFieldType {
    DateTime,
    Date,
    String,
    ShortString,
    HlPerp,
    UInt,
    UDecimal,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OutcomeTemplateAction {
    RegisterAndAssociateNamedOutcomeFromTemplate,
    RegisterQuestionFromTemplate,
    RegisterStandaloneOutcomeFromTemplate,
    SettleOutcome,
    SettleQuestion,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OutcomeDeployAction {
    RegisterTokensAndStandaloneOutcome,
    RegisterTokensAndQuestion,
    SettleOutcome,
    SettleQuestion2,
    ChangeOutcomeDescription,
    RegisterAndAssociateNamedOutcome,
    ChangeQuestionDescription,
    RegisterTemplate,
    RegisterTemplateGroup,
    RegisterStandaloneOutcomeFromTemplate,
    RegisterQuestionFromTemplate,
    RegisterAndAssociateNamedOutcomeFromTemplate,
    SetSubDeployers,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OutcomeEntryKind {
    StandaloneOutcome,
    Question,
    QuestionOutcome,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OutcomeTokenOp {
    SplitOutcome,
    MergeOutcome,
    MergeQuestion,
    NegateOutcome,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DexTransfer {
    pub dex: String,
    pub ntl: u64,
    pub is_deposit: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VenueActivate {
    Activate,
    Deactivate,
}

macro_rules! mk_reader {
    ($fn_name:ident, $ty:ty) => {
        #[inline(never)]
        pub fn $fn_name(s: &str) -> Result<$ty, serde_json::Error> {
            serde_json::from_str(s)
        }
    };
}

mk_reader!(decode_dex_kind, DexKind);
mk_reader!(decode_disabled_state, DisabledState);
mk_reader!(decode_hip3_star, Hip3Star);
mk_reader!(decode_perp_deploy_action, PerpDeployAction);
mk_reader!(decode_register_perp_asset, RegisterPerpAsset);
mk_reader!(decode_register_perp_asset2, RegisterPerpAsset2);
mk_reader!(decode_outcome_field_type, OutcomeFieldType);
mk_reader!(decode_outcome_template_action, OutcomeTemplateAction);
mk_reader!(decode_outcome_deploy_action, OutcomeDeployAction);
mk_reader!(decode_outcome_entry_kind, OutcomeEntryKind);
mk_reader!(decode_outcome_token_op, OutcomeTokenOp);
mk_reader!(decode_dex_transfer, DexTransfer);
mk_reader!(decode_venue_activate, VenueActivate);

fn main() {
    black_box(rodata_consts::read_max_perps as fn(usize) -> usize);
    black_box(rodata_consts::read_default_time as fn() -> &'static Time12);
    black_box(decode_dex_kind as fn(&str) -> Result<DexKind, serde_json::Error>);
    black_box(decode_disabled_state as fn(&str) -> Result<DisabledState, serde_json::Error>);
    black_box(decode_hip3_star as fn(&str) -> Result<Hip3Star, serde_json::Error>);
    black_box(decode_perp_deploy_action as fn(&str) -> Result<PerpDeployAction, serde_json::Error>);
    black_box(decode_register_perp_asset as fn(&str) -> Result<RegisterPerpAsset, serde_json::Error>);
    black_box(decode_register_perp_asset2 as fn(&str) -> Result<RegisterPerpAsset2, serde_json::Error>);
    black_box(decode_outcome_field_type as fn(&str) -> Result<OutcomeFieldType, serde_json::Error>);
    black_box(decode_outcome_template_action as fn(&str) -> Result<OutcomeTemplateAction, serde_json::Error>);
    black_box(decode_outcome_deploy_action as fn(&str) -> Result<OutcomeDeployAction, serde_json::Error>);
    black_box(decode_outcome_entry_kind as fn(&str) -> Result<OutcomeEntryKind, serde_json::Error>);
    black_box(decode_outcome_token_op as fn(&str) -> Result<OutcomeTokenOp, serde_json::Error>);
    black_box(decode_dex_transfer as fn(&str) -> Result<DexTransfer, serde_json::Error>);
    black_box(decode_venue_activate as fn(&str) -> Result<VenueActivate, serde_json::Error>);
}
