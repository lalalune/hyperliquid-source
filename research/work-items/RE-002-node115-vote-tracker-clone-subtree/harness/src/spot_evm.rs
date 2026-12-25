//! Spot tokens and the spot clearinghouse.
use super::*;
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AlloyFixedBytes<const N: usize>(pub [u8; N]);

pub type AlloyAddress = AlloyFixedBytes<20>;
pub type AlloyB256 = AlloyFixedBytes<32>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TokenId(pub H128);

#[derive(Clone)]
pub struct TokenInfos(pub Vec<trackers::TokenInfo>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QuoteTokenStatus {
    Enabled,
    Disabled,
}

#[derive(Clone)]
pub struct Aqav2DayHistory {
    pub s: Wei,
    pub r: f64,
    pub i: Wei,
    pub a: bool,
}

#[derive(Clone)]
pub struct Aqav2TokenInfo {
    pub tes: User,
    pub trs: User,
    pub tea: AlloyAddress,
    pub erc: AlloyAddress,
    pub ie: bool,
    pub wo: L1Map<exch::Date, Wei>,
    pub ts: Wei,
    pub h: L1Map<exch::Date, Aqav2DayHistory>,
}

#[derive(Clone)]
pub struct EvmEscrowCounter {
    pub n: u64,
    pub t: Time,
}

#[derive(Clone)]
pub struct SpotMeta {
    pub spot_infos: Vec<trackers::SpotInfo>,
    pub token_infos: TokenInfos,
    pub token_id_to_token: L1Map<TokenId, Token>,
    pub canonical_tokens2: Vec<Token>,
    pub allow_duplicate_token_names: bool,
    pub token_to_approx_usdc_pxs: L1Map<Token, UsdcPx>,
    pub liquid_base_tokens: BTreeSet<Token>,
    pub token_name_to_canonical_deployer: L1Map<trackers::TokenName, User>,
    pub token_to_first_time_enabled_as_quote: L1Map<Token, Time>,
    pub liquid_quote_tokens: BTreeSet<Token>,
    pub quote_token_to_status: L1Map<Token, QuoteTokenStatus>,
    pub outr: oracle_hip3::OutcomeTracker,
    pub ta2: L1Map<Token, Aqav2TokenInfo>,
    pub dtl: exch::SeqMap<User, String>,
}

#[derive(Clone)]
pub struct SpotClearinghouse {
    pub meta: SpotMeta,
    pub user_states: exch::SeqMap<User, book::SpotUserState>,
    pub daily_exchange_scaled_and_raw_vlms: book::DailyScaledVlms,
    pub token_to_genesis: L1Map<Token, exch::TokenGenesis>,
    pub token_to_max_supply: L1Map<Token, Wei>,
    pub token_fees_collected: L1Map<Token, Wei>,
    pub native_token: Option<Token>,
    pub spot_dusting_opted_out_users: BTreeSet<User>,
    pub evm_transfer_escrows: L1Map<User, L1Map<Token, Wei>>,
    pub eec: EvmEscrowCounter,
    pub eebl: Option<votes::EvmEscrowLimits>,
    pub token_to_pending_evm_contract: L1Map<Token, small::EvmContract>,
    pub pmr: L1Map<User, BTreeSet<Token>>,
    pub soh: oracle_hip3::SettledOutcomeHistory,
}
