//! Node #115 `/info` HTTP request handler, 55-variant `InfoRequest` query
//! dispatcher, localhost `fileSnapshot` gate, snapshot reader-count guard,
//! and rate-limiter timing tracker.
//!
//! Target ELF: `artifacts/node/115/hl-node`
//! SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
//!
//! Grounded directly in node #115 `.text` and `.rodata`:
//! - `0x2e3ed10..0x2e414d3` (`10,179 B`): `router.rs`/`handler.rs`/`handle_request.rs`/`user_ip.rs`
//!   (`"/info"` `0x605aec`, `"Web /info"` `0x605af1`, `"not from localhost: "` `0x4359a1`,
//!   `"handle_request_rate_limiter"` `0x644408`, elapsed-seconds sanitization `0x2e3fca7..0x2e3fd2b`).
//! - `0x2979780..0x29797f9` (`121 B`): Info API future resume-state guard.
//! - `0x29698d0..0x2969e48` (`1,400 B`): conditional second-query tag dispatch.
//! - `0x2744200..0x2744bfa` (`2,554 B`): complete 55-variant `InfoRequest` wire schema.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;

use global_constants::ChainName;
use node115_json_string_scanner::{scan as scan_json_string, Output as ScanOutput};

use crate::request::{first_json_value, parse_info_request_kind, InfoRequestKind};
use crate::response::vault_summaries::{
    creation_cutoff, write_vault_summaries, VaultRelationship, VaultSummary, VaultSummaryCache,
    VaultSummarySource,
};
use crate::response::spot::{BalanceReply, SpotStateReply};
use crate::response::spot_meta::SpotMetaSnapshot;
use crate::response::extended::{
    all_borrow_lend_reserve_states_json, annotation_opt_json, aqav2_interest_history_json,
    clearinghouse_state_json, ClearinghouseStateReply, MarginSummaryReply,
    borrow_lend_reserve_state_json, delegations_json, deploy_auction_status_json,
    exchange_status_json, extra_agents_json, frontend_open_orders_json,
    gossip_priority_auction_status_json, leading_vaults_json, multisig_signers_json,
    open_orders_json, outcome_templates_json,
    perp_categories_json,
    perps_at_open_interest_cap_json, UserRoleReply,
    perp_concise_annotations_json, perp_dex_limits_json, perp_dexs_json, settled_outcome_json,
    settled_question_json, sub_accounts2_json, sub_accounts_json, token_concise_annotations_json,
    user_vault_equities_json, validator_l1_votes_json, votes_json, ActiveAssetDataSnapshot,
    Aqav2InterestEntry, AssetAnnotationSnapshot, AssetPositionSnapshot, BorrowLendReserveStateSnapshot,
    BorrowLendUserStateSnapshot, DelegationEntry, DeployAuctionStatusSnapshot, ExtraAgentEntry,
    FrontendOpenOrderSnapshot, LeadingVaultEntry, OpenOrderSnapshot,
    builtin_margin_table, GossipPriorityAuctionStatusSnapshot, GovernanceVoteEntry,
    MarginTableSnapshot, FIRST_CUSTOM_MARGIN_TABLE_ID,
    MultiSigSignersSnapshot, OutcomeDeployerLimitsSnapshot, OutcomeMetaSnapshot,
    OutcomeTemplateEntry, PerpDexLimitsSnapshot, PerpDexSnapshot, PerpDexStatusSnapshot,
    SettledOutcomeSnapshot,
    SettledQuestionSnapshot, SpotDeployStateSnapshot, SubAccount2Entry, SubAccountEntry,
    UserFeesSnapshot, UserRateLimitSnapshot, UserStarStateSnapshot, UserVaultEquityEntry,
    ValidatorL1VoteEntry,
};
use crate::response::{wire_amount, DelegatorSummary, WireDateTime};
use crate::router::{
    check_request_access, sanitize_elapsed_secs, RequestAccess, HANDLE_REQUEST_RATE_LIMITER,
    HTTP_STATUS_INTERNAL_ERROR, HTTP_STATUS_OK,
};

/// Asset margin mode serialized by `#115` `PerpMetaEntry` (`+0x3a`, `0x2f19810` -> `0x2ec8930` -> `0x2edfbb0`).
/// `Normal` (`0`) is omitted on the wire (`0x2f18821`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PerpMarginMode {
    #[default]
    Normal,
    NoCross,
    StrictIsolated,
}

impl PerpMarginMode {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::NoCross => "noCross",
            Self::StrictIsolated => "strictIsolated",
        }
    }
}

/// Asset growth mode serialized by `#115` `PerpMetaEntry` (`+0x3b`, `0x2f19850` -> `0x2ec3be0` -> `0x2edfa70`).
/// `Disabled` (`1`) is omitted on the wire (`0x2f1883d`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PerpGrowthMode {
    Enabled,
    #[default]
    Disabled,
    Blocked,
}

impl PerpGrowthMode {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Blocked => "blocked",
        }
    }
}

/// Perp universe asset descriptor served by `meta` (`#115` arm 3) / `allPerpMetas` (`#115` arm 4),
/// matching row writer `0x2f186b0` (`0x40` B).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PerpMetaEntry {
    pub name: String,
    pub sz_decimals: u8,
    pub max_leverage: u8,
    pub margin_table_id: u32,
    pub only_isolated: bool,
    pub is_delisted: bool,
    pub margin_mode: PerpMarginMode,
    pub growth_mode: PerpGrowthMode,
    pub last_fee_scale_change_time: Option<WireDateTime>,
    pub deployer_fee_scale: Option<f64>,
}

/// Complete `meta` reply payload (`#115` arm 3, `0x2efda40` -> `0x2f18910`, `0x40` B) and element
/// of `allPerpMetas` (`#115` arm 4, `0x2efa8e0` -> `0x2eb99a0`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PerpMetaSnapshot {
    pub universe: Vec<PerpMetaEntry>,
    /// Custom margin tables in `#115` `L1Map<u32, MarginTable>` iteration order (`0x2ec6470` ->
    /// `0x2eb8dd0`: key order for BTreeMap, head-first ring order for VecDeque). Omitted when empty.
    pub margin_tables: Vec<(u32, MarginTableSnapshot)>,
    pub collateral_token: u64,
}

/// Per-user perp clearinghouse state served by `clearinghouseState`: every member of the
/// #115 arm-8 reply (`0x2efa180` -> `0x2f13fb0`) except `assetPositions`, which are the rows
/// in [`InfoStateSnapshot::asset_positions`].
/// Evidence: `research/work-items/RE-015-i3921-sub-account-replies-115`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PerpClearinghouseSummary {
    pub margin_summary: MarginSummaryReply,
    pub cross_margin_summary: MarginSummaryReply,
    pub cross_maintenance_margin_used: String,
    pub withdrawable: String,
    pub time: u64,
}

impl PerpClearinghouseSummary {
    /// The reply of a user without an account: the values of an empty one ("0.0") at `time`.
    pub fn empty(time: u64) -> Self {
        let zero = MarginSummaryReply {
            account_value: "0.0".into(),
            total_ntl_pos: "0.0".into(),
            total_raw_usd: "0.0".into(),
            total_margin_used: "0.0".into(),
        };
        Self {
            margin_summary: zero.clone(),
            cross_margin_summary: zero,
            cross_maintenance_margin_used: "0.0".into(),
            withdrawable: "0.0".into(),
            time,
        }
    }

    fn with_positions(self, asset_positions: Vec<AssetPositionSnapshot>) -> ClearinghouseStateReply {
        ClearinghouseStateReply {
            margin_summary: self.margin_summary,
            cross_margin_summary: self.cross_margin_summary,
            cross_maintenance_margin_used: self.cross_maintenance_margin_used,
            withdrawable: self.withdrawable,
            asset_positions,
            time: self.time,
        }
    }
}

/// Stored tag at account value +0x3c. Tags 3 and 4 reverse order on the wire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UserAbstraction {
    #[default]
    Default,
    Disabled,
    Dex,
    Unified,
    Portfolio,
}

/// Read-only projection of the two state flags and per-user tags.
#[derive(Clone, Debug, Default)]
pub struct AbstractionState {
    pub disable_portfolio: bool,
    pub disable_other: bool,
    pub users: BTreeMap<[u8; 20], UserAbstraction>,
}

impl AbstractionState {
    /// Project only the requested users from a stable #115 reader snapshot.
    /// Resolve absolute addresses including the relocated lazy default. A pristine
    /// constructor is evaluated only for its tag, without modifying the input.
    pub fn from_reader<'a>(
        reader: &[u8],
        users: impl IntoIterator<Item = [u8; 20]>,
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
    ) -> Result<Self, crate::position::CallerStop> {
        use crate::position::CallerStop::{ContextSnapshot, UserInitialization};
        let ptr = reader.get(0xb00..0xb08).ok_or(ContextSnapshot)?;
        let ptr = u64::from_le_bytes(ptr.try_into().unwrap());
        if ptr == 0 {
            return Err(ContextSnapshot);
        }
        let state = resolve(ptr).ok_or(ContextSnapshot)?;
        let flags = state.get(0x7b8..0x7ba).ok_or(ContextSnapshot)?;
        let mut result = Self {
            disable_portfolio: flags[0] == 1,
            disable_other: flags[1] != 0,
            users: BTreeMap::new(),
        };
        for user in users {
            let selected = crate::position::cache::user_tag(state, &user, &resolve)?;
            let default = resolve(0x64fd9b0).ok_or(ContextSnapshot)?;
            // 0x2a929f0 copies the result of the relocated constructor at
            // 0x3d1e770. Its +60 word 0x0200 has a zero low byte.
            let fallback = match default.get(64..68).ok_or(ContextSnapshot)? {
                [0, 0, 0, 0] => default[60],
                [3, 0, 0, 0] if default[..8] == 0x3d1e770u64.to_le_bytes() => 0,
                _ => return Err(UserInitialization),
            };
            let mode = match selected.unwrap_or(fallback) {
                0 => UserAbstraction::Default,
                1 => UserAbstraction::Disabled,
                2 => UserAbstraction::Dex,
                3 => UserAbstraction::Unified,
                4 => UserAbstraction::Portfolio,
                _ => return Err(ContextSnapshot),
            };
            result.users.insert(user, mode);
        }
        Ok(result)
    }

    fn response(&self, user: &[u8; 20], dex_only: bool) -> &'static str {
        use UserAbstraction::*;
        let stored = self.users.get(user).copied().unwrap_or_default();
        let disabled = match stored {
            Portfolio => self.disable_portfolio,
            _ => self.disable_other,
        };
        let effective = if disabled { Disabled } else { stored };
        // 0x2a43400 and 0x2a50677 select different response tags.
        match (dex_only, effective) {
            (true, Default) => "null",
            (true, Dex) => "true",
            (true, _) => "false",
            (false, Default) => r#""default""#,
            (false, Disabled) => r#""disabled""#,
            (false, Dex) => r#""dexAbstraction""#,
            (false, Unified) => r#""unifiedAccount""#,
            (false, Portfolio) => r#""portfolioMargin""#,
        }
    }
}

/// Snapshot of a vault and the signed result of its equity query (0x2ed7922).
#[derive(Clone, Debug)]
pub struct VaultSnapshot {
    pub name: String,
    pub vault_address: [u8; 20],
    pub leader: [u8; 20],
    pub is_closed: bool,
    pub relationship: VaultRelationship,
    pub create_time_millis: u64,
    pub equity: i64,
}

impl VaultSnapshot {
    fn summary(&self) -> VaultSummary {
        VaultSummary::from_source(
            &VaultSummarySource {
                name: &self.name,
                vault_address: self.vault_address,
                leader: self.leader,
                is_closed: self.is_closed,
                relationship: &self.relationship,
                create_time_millis: self.create_time_millis,
            },
            self.equity,
        )
    }
}

/// One entry from the owner's extra agent vector at 0x2b7c650.
/// Date words come from offsets 24, 28 and 32 of a 56-byte source row.
#[derive(Clone, Debug)]
pub struct ExtraAgentSnapshot {
    pub name: String,
    pub address: [u8; 20],
    /// Zero means absent. Otherwise year, ordinal and four calendar flag bits.
    pub packed_date: i32,
    pub seconds: u32,
    pub nanoseconds: u32,
}

impl ExtraAgentSnapshot {
    // 0x294a930 preserves the option tag even when the timestamp clamps to zero.
    fn valid_until(&self) -> Option<u64> {
        if self.packed_date == 0 {
            return None;
        }
        let years = i64::from(self.packed_date >> 13) - 1;
        let ordinal = i64::from((self.packed_date >> 4) & 0x1ff);
        let days = years * 365 + years.div_euclid(4) - years.div_euclid(100)
            + years.div_euclid(400)
            + ordinal
            - 719_163;
        let seconds = days * 86_400 + i64::from(self.seconds);
        Some((seconds * 1_000 + i64::from(self.nanoseconds / 1_000_000)).max(0) as u64)
    }
}

/// Read-only ABCI state snapshot consumed by `InfoApiServer` across all 55 `InfoRequestKind` variants.
#[derive(Clone, Debug)]
pub struct InfoStateSnapshot {
    pub chain: ChainName,
    pub height: u64,
    pub exchange_time_ms: u64,
    /// Special statuses served by `exchangeStatus` (`#115` arm 11, `0x2f06da0`, `Option<Vec<String>>`).
    pub exchange_special_statuses: Option<Vec<String>>,
    pub perp_universe: Vec<PerpMetaEntry>,
    /// Custom margin tables serialized under `"marginTables"` in `meta` (`#115` PerpMeta `+0x18..+0x38`,
    /// omitted when empty).
    pub perp_margin_tables: Vec<(u32, MarginTableSnapshot)>,
    /// Unsigned token index serialized at #115 PerpMeta +0x38.
    pub perp_collateral_token: u64,
    /// Optional explicit multi-DEX list for `allPerpMetas` (`#115` arm 4, `0x2efa8e0` -> `0x2eb99a0`).
    /// When `None`, `allPerpMetas` emits a single-element array from the main DEX fields above.
    pub all_perp_metas: Option<Vec<PerpMetaSnapshot>>,
    /// Vaults in table iteration order. None supplies only the precomputed cache.
    pub vaults: Option<Vec<VaultSnapshot>>,
    /// The long-lived cache, built at node startup and replaced only when a request sees a
    /// different vault count.
    pub vault_cache: VaultSummaryCache,
    /// Injected wall clock at the cache read, independent of the exchange timestamp.
    pub vault_now_ms: u64,
    /// Optional structured `spotMeta` snapshot (`#115` arm 5, `0x2ef5c90` -> `0x2f190f0`); when
    /// `Some`, honors `includeDebugDetails` to toggle `debugDetails`. When `None`, serves
    /// `spot_meta_json`.
    pub spot_meta: Option<SpotMetaSnapshot>,
    pub spot_meta_json: String,
    pub clearinghouse_states: BTreeMap<[u8; 20], PerpClearinghouseSummary>,
    /// The `clearinghouseState` reply per registered DEX name and user. #115 computes the whole
    /// reply from the user's account in the clearinghouse of the selected DEX (`0x2b91fcb`,
    /// `0x2b91ff5`), so a user without one there gets an empty account. The first DEX, which has
    /// no name, is `clearinghouse_states` and `asset_positions`.
    pub dex_clearinghouse_states: BTreeMap<String, BTreeMap<[u8; 20], ClearinghouseStateReply>>,
    /// Ordered rows for the matching owner in clearinghouse_states.
    pub asset_positions: BTreeMap<[u8; 20], Vec<AssetPositionSnapshot>>,
    /// The arm-9 `spotClearinghouseState` value per user; a user without one gets
    /// `{"balances":[]}`.
    pub spot_states: BTreeMap<[u8; 20], SpotStateReply>,
    /// The balance rows from before the margin calculation (0x296a4c6).
    /// Supply a row list, even an empty one, whenever those rows differ
    /// from the corresponding spot_states entry. Otherwise both views
    /// share its balances. Escrows and account mode are common to both.
    pub spot_balances_without_margin: BTreeMap<[u8; 20], Vec<BalanceReply>>,
    /// Open orders per user; `openOrders` projects each row to the arm-10 layout (`#115` `0x2f143b0`)
    /// via [`FrontendOpenOrderSnapshot::to_open_order`], and `frontendOpenOrders` emits the full
    /// 16-field arm-12 row (`0x2f15790`).
    pub open_orders: BTreeMap<[u8; 20], Vec<FrontendOpenOrderSnapshot>>,
    pub delegator_summaries: BTreeMap<[u8; 20], DelegatorSummary>,
    pub max_builder_fees: BTreeMap<([u8; 20], [u8; 20]), u64>,
    pub extra_agents: BTreeMap<[u8; 20], Vec<ExtraAgentSnapshot>>,
    pub abstraction: AbstractionState,
    pub user_roles: BTreeMap<[u8; 20], UserRoleReply>,
    pub perp_dexs: Vec<String>,
    /// Full perpetual DEX schemas served by `perpDexs` (`#115` arm 35, `0x2eb4e10` -> `0x2f151b0`).
    /// `None` represents the main DEX (`null`); `Some(...)` emits the full 10-field object.
    pub perp_dex_entries: Vec<Option<PerpDexSnapshot>>,
    /// Main registry row's stored asset IDs (0x44883f0). An empty set is
    /// authoritative. Snapshots without the IDs use the projected names below.
    pub main_assets_at_open_interest_cap: Option<std::collections::BTreeSet<u64>>,
    pub perps_at_oi_cap: std::collections::BTreeSet<String>,
    /// Aggregate snapshot index. Per-user responses use the owner-keyed fee map.
    pub approved_builders: Vec<[u8; 20]>,
    // === Extended #115 ABCI state tables backing the 32 remaining InfoRequestKind variants ===
    pub outcome_meta: OutcomeMetaSnapshot,
    pub outcome_deployer_limits: BTreeMap<String, OutcomeDeployerLimitsSnapshot>,
    pub active_asset_data: BTreeMap<([u8; 20], String), ActiveAssetDataSnapshot>,
    pub user_vault_equities: BTreeMap<[u8; 20], Vec<UserVaultEquityEntry>>,
    pub sub_accounts: BTreeMap<[u8; 20], Vec<SubAccountEntry>>,
    pub sub_accounts_2: BTreeMap<[u8; 20], Vec<SubAccount2Entry>>,
    pub user_fees: BTreeMap<[u8; 20], UserFeesSnapshot>,
    pub user_rate_limits: BTreeMap<[u8; 20], UserRateLimitSnapshot>,
    pub spot_deploy_states: BTreeMap<[u8; 20], SpotDeployStateSnapshot>,
    pub spot_pair_deploy_auction_status: Option<DeployAuctionStatusSnapshot>,
    pub perp_deploy_auction_status: Option<DeployAuctionStatusSnapshot>,
    pub user_votes: BTreeMap<[u8; 20], Vec<GovernanceVoteEntry>>,
    pub user_delegations: BTreeMap<[u8; 20], Vec<DelegationEntry>>,
    pub user_to_multisig_signers: BTreeMap<[u8; 20], MultiSigSignersSnapshot>,
    pub perp_dex_limits: BTreeMap<String, PerpDexLimitsSnapshot>,
    pub validator_l1_votes: Vec<ValidatorL1VoteEntry>,
    pub margin_tables: BTreeMap<(String, u32), MarginTableSnapshot>,
    pub perp_dex_statuses: BTreeMap<String, PerpDexStatusSnapshot>,
    pub borrow_lend_user_states: BTreeMap<[u8; 20], BorrowLendUserStateSnapshot>,
    pub borrow_lend_reserve_states: BTreeMap<u64, Option<BorrowLendReserveStateSnapshot>>,
    pub perp_annotations: BTreeMap<String, AssetAnnotationSnapshot>,
    /// Registered perp names of each HIP-3 DEX, keyed by DEX name and written as the registry
    /// holds them (`abc:FOO`); the main DEX's names are `perp_universe`. `perpAnnotation` refuses
    /// a coin its DEX does not list (`PerpDex::parse_perp` `0x421a8b0`, error 0x68).
    pub perp_dex_coins: BTreeMap<String, Vec<String>>,
    pub token_annotations: BTreeMap<u64, AssetAnnotationSnapshot>,
    /// Tokens whose class (`0x3c07600`) is not 0: in the excluded-token set or linked to an
    /// outcome. `tokenAnnotation` answers `null` for them (closure `0x2a40320`) and
    /// `tokenConciseAnnotations` skips them (iterator `0x294cb00`); RE-015-i3921-token-annotation-115.
    pub hidden_tokens: std::collections::BTreeSet<u64>,
    pub settled_outcomes: BTreeMap<u64, SettledOutcomeSnapshot>,
    pub settled_questions: BTreeMap<u64, SettledQuestionSnapshot>,
    pub gossip_priority_auction_status: Option<GossipPriorityAuctionStatusSnapshot>,
    pub outcome_templates: Vec<OutcomeTemplateEntry>,
    pub aqav2_interest_history: BTreeMap<u32, Vec<Aqav2InterestEntry>>,
    pub user_star_states: BTreeMap<[u8; 20], UserStarStateSnapshot>,
}

impl InfoStateSnapshot {
    pub fn new(chain: ChainName, height: u64, exchange_time_ms: u64) -> Self {
        Self {
            chain,
            height,
            exchange_time_ms,
            exchange_special_statuses: None,
            perp_universe: Vec::new(),
            perp_margin_tables: Vec::new(),
            perp_collateral_token: 0,
            all_perp_metas: None,
            vaults: None,
            // The startup build of a node whose vault table was empty.
            vault_cache: VaultSummaryCache::from_startup_build(Vec::new()),
            vault_now_ms: exchange_time_ms,
            spot_meta: None,
            spot_meta_json: r#"{"universe":[],"tokens":[]}"#.to_string(),
            clearinghouse_states: BTreeMap::new(),
            dex_clearinghouse_states: BTreeMap::new(),
            asset_positions: BTreeMap::new(),
            spot_states: BTreeMap::new(),
            spot_balances_without_margin: BTreeMap::new(),
            open_orders: BTreeMap::new(),
            delegator_summaries: BTreeMap::new(),
            max_builder_fees: BTreeMap::new(),
            extra_agents: BTreeMap::new(),
            abstraction: AbstractionState::default(),
            user_roles: BTreeMap::new(),
            perp_dexs: vec![String::new()],
            perp_dex_entries: vec![None],
            main_assets_at_open_interest_cap: None,
            perps_at_oi_cap: std::collections::BTreeSet::new(),
            approved_builders: Vec::new(),
            outcome_meta: OutcomeMetaSnapshot::default(),
            outcome_deployer_limits: BTreeMap::new(),
            active_asset_data: BTreeMap::new(),
            user_vault_equities: BTreeMap::new(),
            sub_accounts: BTreeMap::new(),
            sub_accounts_2: BTreeMap::new(),
            user_fees: BTreeMap::new(),
            user_rate_limits: BTreeMap::new(),
            spot_deploy_states: BTreeMap::new(),
            spot_pair_deploy_auction_status: None,
            perp_deploy_auction_status: None,
            user_votes: BTreeMap::new(),
            user_delegations: BTreeMap::new(),
            user_to_multisig_signers: BTreeMap::new(),
            perp_dex_limits: BTreeMap::new(),
            validator_l1_votes: Vec::new(),
            margin_tables: BTreeMap::new(),
            perp_dex_statuses: BTreeMap::new(),
            borrow_lend_user_states: BTreeMap::new(),
            borrow_lend_reserve_states: BTreeMap::new(),
            perp_annotations: BTreeMap::new(),
            perp_dex_coins: BTreeMap::new(),
            token_annotations: BTreeMap::new(),
            hidden_tokens: std::collections::BTreeSet::new(),
            settled_outcomes: BTreeMap::new(),
            settled_questions: BTreeMap::new(),
            gossip_priority_auction_status: None,
            outcome_templates: Vec::new(),
            aqav2_interest_history: BTreeMap::new(),
            user_star_states: BTreeMap::new(),
        }
    }
}

/// Observed rate-limiter timing sample recorded per request under `handle_request_rate_limiter`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RateLimiterMetricSample {
    pub metric_label: &'static str,
    pub kind: InfoRequestKind,
    pub sanitized_elapsed_secs: f64,
}

/// HTTP response emitted by `InfoApiServer::handle_post`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InfoHttpResponse {
    pub status: u16,
    pub body: String,
}

/// Body of the #115 handler's error reply: the JSON value `null`, sent with
/// `Content-Type: application/json` (RE-015-i3921-dex-refusal-115). A failed query ends the
/// service future with tag 0x39; the handler `0x2e3ed10` turns that into reply tag 4 with status
/// 500, and the reply conversion `0x2b92590` answers tag 4 with `0x2e4a270`, which writes the four
/// bytes at `0x459f48`. The query's error value is dropped, not shown.
pub const SERVICE_ERROR_BODY: &str = "null";

impl InfoHttpResponse {
    /// The #115 answer to a request whose query fails: status 500, body `null`.
    pub fn service_error() -> Self {
        Self {
            status: HTTP_STATUS_INTERNAL_ERROR,
            body: SERVICE_ERROR_BODY.to_string(),
        }
    }
}

/// Longest DEX name the #115 readers pass to the registry lookup (`cmp $0x65; jb` at
/// `0x297b77b` and `0x297bb6e`, `cmp $0x64; jbe` at `0x297acfb`). A longer name fails with 0x158.
pub const MAX_DEX_NAME_LEN: usize = 100;

/// Whether the #115 DEX-name readers of `meta` (`0x297b760`), `clearinghouseState`
/// (`0x297bb50`) and `subAccounts` (`0x297acc0`) refuse `dex`. The empty name selects the first
/// registry row. Any other name must equal, byte for byte, the name of a HIP-3 row
/// (`PerpDexs::get_by_name` `0x446af70`); otherwise the lookup fails with 0x156.
/// `perp_dexs` lists the registered names with the empty main DEX, as the `perpDexs` reply.
pub fn dex_name_refused(perp_dexs: &[String], dex: &str) -> bool {
    dex.len() > MAX_DEX_NAME_LEN
        || (!dex.is_empty() && !perp_dexs.iter().any(|name| !name.is_empty() && name == dex))
}

/// Whether the #115 order collector refuses `dex` for `openOrders` /
/// `frontendOpenOrders`: only `ALL_DEXS` bypasses the registry lookup
/// (`0x2b7c502`; see `hl-node` `http_server/refused_writers.rs`), every other
/// name goes through the same lookup as `clearinghouseState`, so an unknown
/// or over-long name is answered 500 `null`, not the user's orders.
pub fn open_orders_dex_refused(perp_dexs: &[String], dex: &str) -> bool {
    dex != "ALL_DEXS" && dex_name_refused(perp_dexs, dex)
}

/// Whether an order row belongs to the DEX an `openOrders` /
/// `frontendOpenOrders` request selected: `ALL_DEXS` keeps every row, the
/// empty name keeps only main-DEX coins, and a named DEX keeps only its
/// `dex:COIN` rows (the prefix split `perp_coin_refused` uses). The arms used
/// to ignore `dex` entirely, so a main-DEX request also listed HIP-3 orders
/// and a named-DEX request listed the main DEX's. Static basis in #115
/// (research/work-items/RE-012-info-dex-orders-115): a named DEX calls the
/// per-DEX reader `0x2c6f300` once (`0x2b7c55e`) with that DEX's index, only
/// index 0 (main) also chains the spot books, and `ALL_DEXS` iterates every DEX
/// (`0x23477a0`). Assumes snapshot rows carry the `dex:COIN` name of their DEX.
fn coin_in_dex(coin: &str, dex: &str) -> bool {
    dex == "ALL_DEXS" || coin.split_once(':').map_or("", |(prefix, _)| prefix) == dex
}

/// Whether the #115 `perpAnnotation` query `0x297bfa0` refuses `coin` (500 `null`): a coin of
/// more than 100 bytes (0x158), a DEX name (the bytes before the first `:`, else the main DEX)
/// that `dex_name_refused` refuses (0x156), or a coin that DEX does not list, compared whole
/// (`PerpDex::parse_perp` `0x421a8b0`, 0x68). Otherwise the answer is the coin's annotation or
/// `null` (`RE-015-i3921-perp-annotation-115`).
pub fn perp_coin_refused(snapshot: &InfoStateSnapshot, coin: &str) -> bool {
    if coin.len() > MAX_DEX_NAME_LEN {
        return true;
    }
    let dex = coin.split_once(':').map_or("", |(dex, _)| dex);
    if dex_name_refused(&snapshot.perp_dexs, dex) {
        return true;
    }
    if dex.is_empty() {
        !snapshot.perp_universe.iter().any(|perp| perp.name == coin)
    } else {
        !snapshot
            .perp_dex_coins
            .get(dex)
            .is_some_and(|coins| coins.iter().any(|name| name == coin))
    }
}

/// Node #115 `/info` server coordinating strict request parsing, localhost gating,
/// snapshot reader-count tracking (`S+0x6a8`), rate-limiter metrics, and all 55
/// `InfoRequestKind` responses.
#[derive(Clone, Debug)]
pub struct InfoApiServer {
    pub snapshot: InfoStateSnapshot,
    active_snapshot_readers: usize,
    pub total_requests: u64,
    pub last_metric: Option<RateLimiterMetricSample>,
}

impl InfoApiServer {
    pub fn new(snapshot: InfoStateSnapshot) -> Self {
        Self {
            snapshot,
            active_snapshot_readers: 0,
            total_requests: 0,
            last_metric: None,
        }
    }

    pub const fn active_snapshot_readers(&self) -> usize {
        self.active_snapshot_readers
    }

    fn empty_clearinghouse_state(&self) -> PerpClearinghouseSummary {
        PerpClearinghouseSummary::empty(self.snapshot.exchange_time_ms)
    }

    fn first_dex_clearinghouse_state(&self, user: &[u8; 20]) -> ClearinghouseStateReply {
        let stored = self.snapshot.clearinghouse_states.get(user);
        // Rows are read only for a stored account.
        let rows = stored.and_then(|_| self.snapshot.asset_positions.get(user));
        let summary = stored.cloned().unwrap_or_else(|| self.empty_clearinghouse_state());
        summary.with_positions(
            rows.into_iter()
                .flatten()
                .filter(|row| coin_in_dex(&row.coin, ""))
                .cloned()
                .collect(),
        )
    }

    fn named_dex_clearinghouse_state(&self, dex: &str, user: &[u8; 20]) -> ClearinghouseStateReply {
        let users = self.snapshot.dex_clearinghouse_states.get(dex);
        users
            .and_then(|users| users.get(user))
            .cloned()
            .unwrap_or_else(|| self.empty_clearinghouse_state().with_positions(Vec::new()))
    }

    /// Handle one HTTP `POST /info` request from `peer_ip` with raw JSON `body` and
    /// caller-measured `elapsed_secs`.
    pub fn handle_post(
        &mut self,
        peer_ip: IpAddr,
        body: &[u8],
        elapsed_secs: f64,
    ) -> InfoHttpResponse {
        self.total_requests = self.total_requests.saturating_add(1);
        let (kind, body) = match read_info_body(body) {
            Ok(request) => request,
            Err(response) => return response,
        };

        // #115 decodes the whole request before its handler runs, so a bad field is
        // refused before the localhost gate and the missing-state replies.
        if let Err(resp) = validate_request_fields(kind, body) {
            return resp;
        }

        // Only a local client gets a file. Others get the reply of a written one (`0x2976aaf`).
        if check_request_access(kind, peer_ip) == RequestAccess::RejectedNotLocalhost {
            return InfoHttpResponse { status: HTTP_STATUS_OK, body: "null".to_string() };
        }

        // Acquire snapshot reader-count guard (mirrors S+0x6a8 in 0x2a52620 / 0x2a3ceb0)
        self.active_snapshot_readers += 1;
        let response = self.dispatch_kind(kind, body);
        self.active_snapshot_readers -= 1;

        self.last_metric = Some(RateLimiterMetricSample {
            metric_label: HANDLE_REQUEST_RATE_LIMITER,
            kind,
            sanitized_elapsed_secs: sanitize_elapsed_secs(elapsed_secs),
        });
        response
    }

    fn dispatch_kind(&mut self, kind: InfoRequestKind, body: &[u8]) -> InfoHttpResponse {
        match kind {
            // The file, and most members of the web data, need state that the snapshot does not have.
            InfoRequestKind::FileSnapshot | InfoRequestKind::WebData2 | InfoRequestKind::WebData3 => {
                InfoHttpResponse {
                    status: HTTP_STATUS_INTERNAL_ERROR,
                    body: format!(
                        r#"{{"error":"{} requires state that is not loaded"}}"#,
                        kind.as_wire_name()
                    ),
                }
            }
            InfoRequestKind::MaxMarketOrderNtls => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: crate::response::max_market_order_ntls_json(),
            },
            InfoRequestKind::Meta => {
                // `meta` declares an optional `dex`: a mistyped
                // value is a deserialize failure, not the empty dex
                // answered with a 200.
                let dex = match extract_defaulted_dex(body) {
                    Ok(dex) => dex,
                    Err(resp) => return resp,
                };
                if dex_name_refused(&self.snapshot.perp_dexs, &dex) {
                    return InfoHttpResponse::service_error();
                }
                // A named DEX selects that DEX's universe, not the main
                // one: `all_perp_metas` is the multi-DEX list in
                // `perp_dexs` registry order (the `allPerpMetas` reply),
                // so the entry at the dex's registry index is its
                // `meta` reply. Serving `format_perp_meta_json()` for
                // every accepted dex answered e.g. `{"type":"meta",
                // "dex":"abc"}` with the main DEX's universe. When the
                // snapshot carries no per-DEX list, keep the previous
                // main-DEX answer for an incomplete snapshot.
                let body = if dex.is_empty() {
                    self.format_perp_meta_json()
                } else {
                    self.snapshot
                        .perp_dexs
                        .iter()
                        .position(|name| name == &dex)
                        .and_then(|index| {
                            self.snapshot.all_perp_metas.as_ref()?.get(index)
                        })
                        .map(perp_meta_snapshot_json)
                        .unwrap_or_else(|| self.format_perp_meta_json())
                };
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body,
                }
            }
            InfoRequestKind::AllPerpMetas => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: match &self.snapshot.all_perp_metas {
                    Some(metas) => all_perp_metas_json(metas),
                    None => format!("[{}]", self.format_perp_meta_json()),
                },
            },
            InfoRequestKind::ExtraAgents => {
                let user = match extract_required_user_address(body) {
                    Ok(address) => address,
                    Err(response) => return response,
                };
                // 0x294a930 copies all entries, including expired ones, in input order.
                let entries: Vec<ExtraAgentEntry> = self
                    .snapshot
                    .extra_agents
                    .get(&user)
                    .into_iter()
                    .flatten()
                    .map(|agent| ExtraAgentEntry {
                        name: agent.name.clone(),
                        address: agent.address,
                        valid_until: agent.valid_until(),
                    })
                    .collect();
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: extra_agents_json(&entries),
                }
            }
            InfoRequestKind::LeadingVaults => {
                let user = match extract_required_user_address(body) {
                    Ok(address) => address,
                    Err(response) => return response,
                };
                // 0x23703e0 scans the table directly, bypassing the summary cache.
                // The snapshot models well-formed rows with key == vault_address.
                // A cache-only snapshot (`vaults: None`, see the field doc)
                // supplies the same leader/name/address/is_closed fields in
                // its precomputed summaries, as `vaultSummaries` already
                // serves from them; answering `[]` there hid every vault a
                // cache-only provider supplied.
                let entries: Vec<LeadingVaultEntry> = match &self.snapshot.vaults {
                    Some(rows) => rows
                        .iter()
                        .filter(|vault| vault.leader == user && !vault.is_closed)
                        .map(|vault| LeadingVaultEntry {
                            address: vault.vault_address,
                            name: vault.name.clone(),
                        })
                        .collect(),
                    None => self
                        .snapshot
                        .vault_cache
                        .summaries()
                        .iter()
                        .filter(|vault| vault.leader == user && !vault.is_closed)
                        .map(|vault| LeadingVaultEntry {
                            address: vault.vault_address,
                            name: vault.name.clone(),
                        })
                        .collect(),
                };
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: leading_vaults_json(&entries),
                }
            }
            InfoRequestKind::VaultSummaries => {
                let leader = match extract_optional_address_field(body, "leader") {
                    Ok(address) => address,
                    Err(response) => return response,
                };
                // 0x29694b4 skips both compute and update on equal counts,
                // even if the supplied vault fields or equity have changed.
                if let Some(vaults) = &self.snapshot.vaults {
                    self.snapshot.vault_cache.refresh(vaults.len(), || {
                        vaults.iter().map(VaultSnapshot::summary).collect()
                    });
                }
                let cutoff = creation_cutoff(self.snapshot.vault_now_ms);
                let rows = self.snapshot.vault_cache.get(leader.as_ref(), cutoff);
                let mut json = Vec::new();
                write_vault_summaries(&mut json, &rows).expect("Vec write");
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: String::from_utf8(json).expect("vault JSON is UTF-8"),
                }
            }
            InfoRequestKind::SpotMeta => {
                let include_debug = match extract_optional_bool_field(body, "includeDebugDetails") {
                    Ok(v) => v.unwrap_or(false),
                    Err(resp) => return resp,
                };
                let body = match &self.snapshot.spot_meta {
                    Some(meta) => meta.to_json(include_debug),
                    None => self.snapshot.spot_meta_json.clone(),
                };
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body,
                }
            }
            InfoRequestKind::ExchangeStatus => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: exchange_status_json(
                    self.snapshot.exchange_special_statuses.as_deref(),
                    self.snapshot.exchange_time_ms,
                ),
            },
            InfoRequestKind::ClearinghouseState => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let dex = match extract_defaulted_dex(body) {
                    Ok(dex) => dex,
                    Err(resp) => return resp,
                };
                if dex_name_refused(&self.snapshot.perp_dexs, &dex) {
                    return InfoHttpResponse::service_error();
                }
                let reply = if dex.is_empty() {
                    self.first_dex_clearinghouse_state(&user)
                } else {
                    self.named_dex_clearinghouse_state(&dex, &user)
                };
                let body = clearinghouse_state_json(&reply);
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body,
                }
            }
            InfoRequestKind::SpotClearinghouseState => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                // Omitted is false (0x1fbf3da). Present must be a boolean,
                // so null is refused (0x1fbf1bb).
                let ignore = match extract_optional_bool_field(body, "ignorePortfolioMargin") {
                    Ok(flag) => flag.unwrap_or(false),
                    Err(resp) => return resp,
                };
                // At 0x296a535 the flag bypasses the calculation, even for a
                // portfolio margin account. The mode is still emitted at 0x296aa62.
                let body = match self.snapshot.spot_states.get(&user) {
                    None => SpotStateReply::default().to_json(),
                    Some(state) if ignore => {
                        let balances = self
                            .snapshot
                            .spot_balances_without_margin
                            .get(&user)
                            .unwrap_or(&state.balances);
                        state.to_json_for_query(Some(balances))
                    }
                    Some(state) => state.to_json(),
                };
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body,
                }
            }
            InfoRequestKind::OpenOrders => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let dex = match extract_defaulted_dex(body) {
                    Ok(dex) => dex,
                    Err(resp) => return resp,
                };
                if open_orders_dex_refused(&self.snapshot.perp_dexs, &dex) {
                    return InfoHttpResponse::service_error();
                }
                let projected: Vec<OpenOrderSnapshot> = self
                    .snapshot
                    .open_orders
                    .get(&user)
                    .map(|rows| {
                        rows.iter()
                            .filter(|row| coin_in_dex(&row.coin, &dex))
                            .map(FrontendOpenOrderSnapshot::to_open_order)
                            .collect()
                    })
                    .unwrap_or_default();
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: open_orders_json(&projected),
                }
            }
            InfoRequestKind::FrontendOpenOrders => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let dex = match extract_defaulted_dex(body) {
                    Ok(dex) => dex,
                    Err(resp) => return resp,
                };
                if open_orders_dex_refused(&self.snapshot.perp_dexs, &dex) {
                    return InfoHttpResponse::service_error();
                }
                let rows: Vec<FrontendOpenOrderSnapshot> = self
                    .snapshot
                    .open_orders
                    .get(&user)
                    .map(|rows| {
                        rows.iter()
                            .filter(|row| coin_in_dex(&row.coin, &dex))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: frontend_open_orders_json(&rows),
                }
            }
            InfoRequestKind::DelegatorSummary => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let summary = self
                    .snapshot
                    .delegator_summaries
                    .get(&user)
                    .copied()
                    .unwrap_or(DelegatorSummary {
                        delegated: 0.0,
                        undelegated: 0.0,
                        total_pending_withdrawal: 0.0,
                        n_pending_withdrawals: 0,
                    });
                let mut buf = Vec::new();
                let _ = summary.write_json(&mut buf);
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: String::from_utf8(buf).unwrap_or_else(|_| "{}".to_string()),
                }
            }
            InfoRequestKind::MaxBuilderFee => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let builder = match extract_required_address_field(body, "builder") {
                    Ok(b) => b,
                    Err(resp) => return resp,
                };
                let fee = self
                    .snapshot
                    .max_builder_fees
                    .get(&(user, builder))
                    .copied()
                    .unwrap_or(0);
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: fee.to_string(),
                }
            }
            InfoRequestKind::UserAbstraction | InfoRequestKind::UserDexAbstraction => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let dex_only = kind == InfoRequestKind::UserDexAbstraction;
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: self.snapshot.abstraction.response(&user, dex_only).into(),
                }
            }
            InfoRequestKind::UserRole => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let role = self.snapshot.user_roles.get(&user).copied().unwrap_or_default();
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: role.to_json(),
                }
            }
            InfoRequestKind::PerpDexs => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: perp_dexs_json(&self.snapshot.perp_dex_entries),
            },
            InfoRequestKind::PerpsAtOpenInterestCap => {
                let dex = match extract_defaulted_dex(body) {
                    Ok(dex) => dex,
                    Err(resp) => return resp,
                };
                // Slot 31 takes the registry error path at 0x297531c before it builds
                // the set. Even ALL_DEXS is looked up (RE-012-i3921-cap-dex-lookup).
                if dex_name_refused(&self.snapshot.perp_dexs, &dex) {
                    return InfoHttpResponse::service_error();
                }
                // 0x2eec960 walks the market indices, so stored IDs outside the
                // universe are ignored. The Main predicate (0x44883f0) tests a set
                // of numeric IDs before names are sorted and deduplicated.
                let stored = self.snapshot.main_assets_at_open_interest_cap.as_ref();
                let coins = if let Some(assets) = stored.filter(|_| dex.is_empty()) {
                    self.snapshot
                        .perp_universe
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| assets.contains(&(*index as u64)))
                        .map(|(index, market)| {
                            if index < 10_000 { market.name.clone() } else { String::new() }
                        })
                        .collect()
                } else {
                    self.snapshot
                        .perps_at_oi_cap
                        .iter()
                        .filter(|coin| coin.split_once(':').map_or("", |(name, _)| name) == dex)
                        .cloned()
                        .collect()
                };
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: perps_at_open_interest_cap_json(&coins),
                }
            }
            InfoRequestKind::ApprovedBuilders => approved_builders_response(body, |user| {
                self.snapshot
                    .max_builder_fees
                    .range((user, [0; 20])..=(user, [u8::MAX; 20]))
                    // A stored max fee of 0 is how an approval is
                    // revoked (`maxBuilderFee` answers 0 for no
                    // approval), so that builder is no longer
                    // approved and must not be listed.
                    .filter(|(_, &fee)| fee > 0)
                    .map(|(&(_, builder), _)| builder)
            }),
            // 32 remaining InfoRequestKind variants grounded in node #115 0x2f00c30 (jt 0x642598).
            InfoRequestKind::OutcomeMeta => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: self.snapshot.outcome_meta.to_json(),
            },
            InfoRequestKind::OutcomeDeployerLimits => {
                let venue = match extract_required_string_field(body, "venue") {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                let limits = self
                    .snapshot
                    .outcome_deployer_limits
                    .get(&venue)
                    .copied()
                    .unwrap_or_default();
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: limits.to_json(),
                }
            }
            InfoRequestKind::ActiveAssetData => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let coin = match extract_required_string_field(body, "coin") {
                    Ok(c) => c,
                    Err(resp) => return resp,
                };
                // #115 arm 12 resolves the coin like `perpAnnotation`
                // (`0x2b7ca30`, coin lookup `0x421a8b0`): an unknown,
                // unregistered-DEX, or over-long coin reaches the service
                // error join (500 `null`), not a default 200 reply echoing
                // a coin that does not exist.
                if perp_coin_refused(&self.snapshot, &coin) {
                    return InfoHttpResponse::service_error();
                }
                let data = self
                    .snapshot
                    .active_asset_data
                    .get(&(user, coin.clone()))
                    .cloned()
                    .unwrap_or_default();
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: data.to_json(&user, &coin),
                }
            }
            InfoRequestKind::UserVaultEquities => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let rows = self
                    .snapshot
                    .user_vault_equities
                    .get(&user)
                    .map_or(&[][..], Vec::as_slice);
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: user_vault_equities_json(rows),
                }
            }
            InfoRequestKind::SubAccounts => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let dex = match extract_defaulted_dex(body) {
                    Ok(dex) => dex,
                    Err(resp) => return resp,
                };
                if dex_name_refused(&self.snapshot.perp_dexs, &dex) {
                    return InfoHttpResponse::service_error();
                }
                // The row constructor makes the `clearinghouseState` call
                // for the sub-account and the same DEX (`0x2cfa6c8`).
                let rows = self.snapshot.sub_accounts.get(&user).map(|rows| {
                    rows.iter()
                        .map(|row| {
                            let mut row = row.clone();
                            if dex.is_empty() {
                                row.clearinghouse_state
                                    .asset_positions
                                    .retain(|pos| coin_in_dex(&pos.coin, ""));
                            } else {
                                row.clearinghouse_state =
                                    self.named_dex_clearinghouse_state(&dex, &row.sub_account_user);
                            }
                            row
                        })
                        .collect::<Vec<_>>()
                });
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: sub_accounts_json(rows.as_deref()),
                }
            }
            InfoRequestKind::SubAccounts2 => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let rows = self.snapshot.sub_accounts_2.get(&user).map(Vec::as_slice);
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: sub_accounts2_json(rows),
                }
            }
            InfoRequestKind::UserFees => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let fees = self
                    .snapshot
                    .user_fees
                    .get(&user)
                    .cloned()
                    .unwrap_or_default();
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: fees.to_json(),
                }
            }
            InfoRequestKind::UserRateLimit => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let rl = self
                    .snapshot
                    .user_rate_limits
                    .get(&user)
                    .cloned()
                    .unwrap_or_default();
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: rl.to_json(),
                }
            }
            InfoRequestKind::SpotDeployState => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let state = self
                    .snapshot
                    .spot_deploy_states
                    .get(&user)
                    .cloned()
                    .unwrap_or_default();
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: state.to_json(),
                }
            }
            InfoRequestKind::SpotPairDeployAuctionStatus => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: deploy_auction_status_json(
                    self.snapshot.spot_pair_deploy_auction_status.as_ref(),
                ),
            },
            InfoRequestKind::PerpDeployAuctionStatus => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: deploy_auction_status_json(self.snapshot.perp_deploy_auction_status.as_ref()),
            },
            InfoRequestKind::Votes => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let rows = self
                    .snapshot
                    .user_votes
                    .get(&user)
                    .map_or(&[][..], Vec::as_slice);
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: votes_json(rows),
                }
            }
            InfoRequestKind::Delegations => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let rows = self
                    .snapshot
                    .user_delegations
                    .get(&user)
                    .map_or(&[][..], Vec::as_slice);
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: delegations_json(rows),
                }
            }
            InfoRequestKind::UserToMultiSigSigners => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: multisig_signers_json(self.snapshot.user_to_multisig_signers.get(&user)),
                }
            }
            InfoRequestKind::PerpDexLimits => {
                // `dex` is a required string here (unlike `meta`):
                // node #115 refuses a body without it at
                // deserialization, so defaulting to the empty dex
                // answered a refused request with a 200 `null`.
                let dex = match extract_required_string_field(body, "dex") {
                    Ok(dex) => dex,
                    Err(resp) => return resp,
                };
                // The registry lookup refuses an unknown or over-long
                // name (0x156/0x158) before the limits are read, as in
                // `meta`/`marginTable` above and the hl-node
                // `refused_writers` gate: answering 200 `null` (or a
                // stored row for an unregistered name) served a query
                // #115 answers 500 `null`.
                if dex_name_refused(&self.snapshot.perp_dexs, &dex) {
                    return InfoHttpResponse::service_error();
                }
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: perp_dex_limits_json(self.snapshot.perp_dex_limits.get(&dex)),
                }
            }
            InfoRequestKind::ValidatorL1Votes => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: validator_l1_votes_json(&self.snapshot.validator_l1_votes),
            },
            InfoRequestKind::MarginTable => {
                let dex = match extract_defaulted_dex(body) {
                    Ok(dex) => dex,
                    Err(resp) => return resp,
                };
                let Some(id) = extract_top_level_u64_field(body, "id")
                    .and_then(|value| u32::try_from(value).ok())
                else {
                    return invalid_deserialize_request();
                };
                // #115 (RE-015-i3921-margin-table-refusal-115): the outer future 0x2968470
                // refuses a name of 101 bytes or more (0x158), the query 0x297c430 an unknown DEX
                // (0x156) and an id >= 50 missing from that DEX's custom map (0x16a). Each
                // reaches the service's error join and is answered 500 `null`. Ids below 50 never
                // consult the map: the resolver 0x3c43150 returns the built-in table.
                if dex_name_refused(&self.snapshot.perp_dexs, &dex) {
                    return InfoHttpResponse::service_error();
                }
                let table = if id < FIRST_CUSTOM_MARGIN_TABLE_ID {
                    builtin_margin_table(id)
                } else {
                    match self.snapshot.margin_tables.get(&(dex, id)) {
                        Some(table) => table.clone(),
                        None => return InfoHttpResponse::service_error(),
                    }
                };
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: table.to_json(),
                }
            }
            InfoRequestKind::PerpDexStatus => {
                // Required `dex`, as in `perpDexLimits` above:
                // a missing or null value is a deserialize
                // failure, not the empty dex's default status.
                let dex = match extract_required_string_field(body, "dex") {
                    Ok(dex) => dex,
                    Err(resp) => return resp,
                };
                // Same registry refusal as `perpDexLimits` above: an
                // unknown or over-long name is 500 `null`, not the
                // default status of a DEX that does not exist.
                if dex_name_refused(&self.snapshot.perp_dexs, &dex) {
                    return InfoHttpResponse::service_error();
                }
                let st = self
                    .snapshot
                    .perp_dex_statuses
                    .get(&dex)
                    .cloned()
                    .unwrap_or_default();
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: st.to_json(),
                }
            }
            InfoRequestKind::BorrowLendUserState => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let st = self
                    .snapshot
                    .borrow_lend_user_states
                    .get(&user)
                    .cloned()
                    .unwrap_or_default();
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: st.to_json(),
                }
            }
            InfoRequestKind::BorrowLendReserveState => {
                let Some(token) = extract_top_level_u64_field(body, "token") else {
                    return invalid_deserialize_request();
                };
                // #115 closure 0x2a40cc0 errors for a token without a
                // reserve (0xf1 subtype 0, or 0xfa at/above the token
                // count); the service error join answers 500 `null`
                // (RE-012-i11361-empty-reserve-replies). Only a stored
                // reserve is a 200 reply.
                match self
                    .snapshot
                    .borrow_lend_reserve_states
                    .get(&token)
                    .and_then(Option::as_ref)
                {
                    Some(reserve) => InfoHttpResponse {
                        status: HTTP_STATUS_OK,
                        body: borrow_lend_reserve_state_json(Some(reserve)),
                    },
                    None => InfoHttpResponse::service_error(),
                }
            }
            InfoRequestKind::AllBorrowLendReserveStates => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: all_borrow_lend_reserve_states_json(
                    self.snapshot
                        .borrow_lend_reserve_states
                        .iter()
                        .map(|(&tok, r)| (tok, r.as_ref())),
                ),
            },
            InfoRequestKind::PerpAnnotation => {
                let coin = match extract_required_string_field(body, "coin") {
                    Ok(c) => c,
                    Err(resp) => return resp,
                };
                if perp_coin_refused(&self.snapshot, &coin) {
                    return InfoHttpResponse::service_error();
                }
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: annotation_opt_json(self.snapshot.perp_annotations.get(&coin)),
                }
            }
            // #115 0x2cf9fd0 reads the category of each stored annotation (the same store as
            // perpConciseAnnotations 0x2cfa1e0): a coin without an annotation has no category row
            // (RE-015-i3921-perp-categories-115).
            InfoRequestKind::PerpCategories => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: perp_categories_json(
                    self.snapshot
                        .perp_annotations
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.category.as_str())),
                ),
            },
            InfoRequestKind::PerpConciseAnnotations => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: perp_concise_annotations_json(
                    self.snapshot
                        .perp_annotations
                        .iter()
                        .map(|(k, v)| (k.as_str(), v)),
                ),
            },
            InfoRequestKind::TokenAnnotation => {
                let Some(token) = extract_top_level_u64_field(body, "token") else {
                    return invalid_deserialize_request();
                };
                // #115 0x2a40320: a token beyond the token rows, or whose class is not 0, is
                // answered None, as is a row without an annotation; never an error.
                let annotation = if self.snapshot.hidden_tokens.contains(&token) {
                    None
                } else {
                    self.snapshot.token_annotations.get(&token)
                };
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: annotation_opt_json(annotation),
                }
            }
            InfoRequestKind::TokenConciseAnnotations => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: token_concise_annotations_json(
                    self.snapshot
                        .token_annotations
                        .iter()
                        .filter(|(tok, _)| !self.snapshot.hidden_tokens.contains(tok))
                        .map(|(&tok, v)| (tok, v)),
                ),
            },
            InfoRequestKind::SettledOutcome => {
                let Some(outcome) = extract_top_level_u64_field(body, "outcome") else {
                    return invalid_deserialize_request();
                };
                if let Err(resp) = extract_optional_bool_field(body, "only_use_db") {
                    return resp;
                }
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: settled_outcome_json(self.snapshot.settled_outcomes.get(&outcome)),
                }
            }
            InfoRequestKind::SettledQuestion => {
                let Some(question) = extract_top_level_u64_field(body, "question") else {
                    return invalid_deserialize_request();
                };
                if let Err(resp) = extract_optional_bool_field(body, "only_use_db") {
                    return resp;
                }
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: settled_question_json(self.snapshot.settled_questions.get(&question)),
                }
            }
            InfoRequestKind::GossipPriorityAuctionStatus => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: gossip_priority_auction_status_json(
                    self.snapshot.gossip_priority_auction_status.as_ref(),
                ),
            },
            InfoRequestKind::OutcomeTemplates => InfoHttpResponse {
                status: HTTP_STATUS_OK,
                body: outcome_templates_json(&self.snapshot.outcome_templates),
            },
            InfoRequestKind::Aqav2InterestHistory => {
                let Some(token) = extract_top_level_u64_field(body, "token") else {
                    return invalid_deserialize_request();
                };
                let rows = lookup_numeric(&self.snapshot.aqav2_interest_history, token)
                    .map(Vec::as_slice);
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: aqav2_interest_history_json(rows),
                }
            }
            InfoRequestKind::UserStarState => {
                let user = match extract_required_user_address(body) {
                    Ok(u) => u,
                    Err(resp) => return resp,
                };
                let st = self
                    .snapshot
                    .user_star_states
                    .get(&user)
                    .cloned()
                    .unwrap_or_default();
                InfoHttpResponse {
                    status: HTTP_STATUS_OK,
                    body: st.to_json(),
                }
            },
        }
    }

    fn format_perp_meta_json(&self) -> String {
        perp_meta_with_tables_json(
            &self.snapshot.perp_universe,
            &self.snapshot.perp_margin_tables,
            self.snapshot.perp_collateral_token,
        )
    }
}

/// Serialize `meta` when its custom margin-table map is empty.
pub fn perp_meta_json(universe: &[PerpMetaEntry], collateral_token: u64) -> String {
    perp_meta_with_tables_json(universe, &[], collateral_token)
}

/// Serialize one full `meta` reply (`#115` arm 3, `0x2efda40` -> `0x2f18910`, row writer `0x2f186b0`,
/// optional `marginTables` `0x2ec6470` -> `0x2eb8dd0` omitted when empty).
pub fn perp_meta_snapshot_json(meta: &PerpMetaSnapshot) -> String {
    perp_meta_with_tables_json(&meta.universe, &meta.margin_tables, meta.collateral_token)
}

/// Serialize `allPerpMetas` (`#115` arm 4, `0x2efa8e0` -> `0x2eb99a0` -> `0x2f18910`).
pub fn all_perp_metas_json(metas: &[PerpMetaSnapshot]) -> String {
    let mut out = String::from("[");
    for (i, meta) in metas.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push_str(&perp_meta_snapshot_json(meta));
    }
    out.push(']');
    out
}

fn perp_meta_with_tables_json(
    universe: &[PerpMetaEntry],
    margin_tables: &[(u32, MarginTableSnapshot)],
    collateral_token: u64,
) -> String {
    let mut out = String::from(r#"{"universe":["#);
    for (i, a) in universe.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            r#"{{"szDecimals":{},"name":{},"maxLeverage":{},"marginTableId":{}"#,
            a.sz_decimals,
            json_quote(&a.name),
            a.max_leverage,
            a.margin_table_id
        );
        // #115 0x2f187bb..0x2f1888a: each optional field has its own skip predicate.
        if a.only_isolated {
            out.push_str(r#","onlyIsolated":true"#);
        }
        if a.is_delisted {
            out.push_str(r#","isDelisted":true"#);
        }
        if a.margin_mode != PerpMarginMode::Normal {
            let _ = write!(out, r#","marginMode":"{}""#, a.margin_mode.as_wire_str());
        }
        if a.growth_mode != PerpGrowthMode::Disabled {
            let _ = write!(out, r#","growthMode":"{}""#, a.growth_mode.as_wire_str());
        }
        if let Some(dt) = a.last_fee_scale_change_time {
            let _ = write!(out, r#","lastFeeScaleChangeTime":"{dt}""#);
        }
        if let Some(scale) = a.deployer_fee_scale {
            let _ = write!(out, r#","deployerFeeScale":"{}""#, wire_amount(scale));
        }
        out.push('}');
    }
    out.push(']');
    if !margin_tables.is_empty() {
        out.push_str(r#","marginTables":["#);
        for (i, (id, table)) in margin_tables.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            let _ = write!(out, "[{id},{}]", table.to_json());
        }
        out.push(']');
    }
    let _ = write!(out, r#","collateralToken":{}}}"#, collateral_token);
    out
}

/// #115 reads one JSON value (0x2e45d58). The HTTP reply carries
/// only the rejection text, never the scanner's local diagnostics.
fn read_info_body(body: &[u8]) -> Result<(InfoRequestKind, &[u8]), InfoHttpResponse> {
    if let Ok(kind) = parse_info_request_kind(body) {
        return Ok((kind, body));
    }

    // The strict parser also rejects a second value or trailing text.
    // In that case dispatch only the first value, including for rate limiting.
    let value = first_json_value(body).ok_or_else(|| InfoHttpResponse {
        status: 400, // 0x2f07461
        body: "Failed to parse the request body as JSON".to_string(),
    })?;
    if value.len() < body.len() {
        if let Ok(kind) = parse_info_request_kind(value) {
            return Ok((kind, value));
        }
    }
    Err(invalid_deserialize_request())
}

/// Node #115 approvedBuilders. Resolve only the requested owner's entries
/// (0x2ef4050), retaining map order. The writer at 0x2eb1d90 takes 20-byte
/// keys and emits quoted, full-width lowercase addresses without fee values.
pub fn approved_builders_response<I>(
    body: &[u8],
    lookup: impl FnOnce([u8; 20]) -> I,
) -> InfoHttpResponse
where
    I: IntoIterator<Item = [u8; 20]>,
{
    let user = match extract_required_user_address(body) {
        Ok(user) => user,
        Err(response) => return response,
    };
    let mut body = String::from("[");
    for (index, builder) in lookup(user).into_iter().enumerate() {
        if index != 0 {
            body.push(',');
        }
        body.push('"');
        body.push_str(&encode_0x_addr(&builder));
        body.push('"');
    }
    body.push(']');
    InfoHttpResponse {
        status: HTTP_STATUS_OK,
        body,
    }
}

/// Validate every declared payload field of `kind` the way
/// deserialization would, without answering the request. Dispatch
/// re-checks the same fields arm by arm. Keep the arms in dispatch
/// order so the first failure is the one dispatch would report.
fn validate_request_fields(
    kind: InfoRequestKind,
    body: &[u8],
) -> Result<(), InfoHttpResponse> {
    use InfoRequestKind::*;
    match kind {
        FileSnapshot => validate_file_snapshot_fields(body),
        // Only these two keys use the optional address visitor at 0x200a240.
        WebData2 => extract_optional_address_field(body, "user").map(|_| ()),
        VaultSummaries => extract_optional_address_field(body, "leader").map(|_| ()),
        WebData3
        | ExtraAgents
        | LeadingVaults
        | DelegatorSummary
        | UserAbstraction
        | UserDexAbstraction
        | UserRole
        | UserVaultEquities
        | SubAccounts2
        | UserFees
        | UserRateLimit
        | SpotDeployState
        | Votes
        | Delegations
        | UserToMultiSigSigners
        | ApprovedBuilders
        | BorrowLendUserState
        | UserStarState => extract_required_user_address(body).map(|_| ()),
        Meta | PerpsAtOpenInterestCap => {
            extract_defaulted_dex(body).map(|_| ())
        }
        PerpDexLimits | PerpDexStatus => {
            extract_required_string_field(body, "dex").map(|_| ())
        }
        SpotMeta => extract_optional_bool_field(body, "includeDebugDetails").map(|_| ()),
        ClearinghouseState | OpenOrders | FrontendOpenOrders | SubAccounts => {
            extract_required_user_address(body)?;
            extract_defaulted_dex(body).map(|_| ())
        }
        SpotClearinghouseState => {
            extract_required_user_address(body)?;
            extract_optional_bool_field(body, "ignorePortfolioMargin").map(|_| ())
        }
        MaxBuilderFee => {
            extract_required_user_address(body)?;
            extract_required_address_field(body, "builder").map(|_| ())
        }
        OutcomeDeployerLimits => extract_required_string_field(body, "venue").map(|_| ()),
        ActiveAssetData => {
            extract_required_user_address(body)?;
            extract_required_string_field(body, "coin").map(|_| ())
        }
        MarginTable => {
            extract_defaulted_dex(body)?;
            match extract_top_level_u64_field(body, "id")
                .and_then(|value| u32::try_from(value).ok())
            {
                Some(_) => Ok(()),
                None => Err(invalid_deserialize_request()),
            }
        }
        BorrowLendReserveState | TokenAnnotation | Aqav2InterestHistory => {
            match extract_top_level_u64_field(body, "token") {
                Some(_) => Ok(()),
                None => Err(invalid_deserialize_request()),
            }
        }
        PerpAnnotation => extract_required_string_field(body, "coin").map(|_| ()),
        SettledOutcome => {
            if extract_top_level_u64_field(body, "outcome").is_none() {
                return Err(invalid_deserialize_request());
            }
            extract_optional_bool_field(body, "only_use_db").map(|_| ())
        }
        SettledQuestion => {
            if extract_top_level_u64_field(body, "question").is_none() {
                return Err(invalid_deserialize_request());
            }
            extract_optional_bool_field(body, "only_use_db").map(|_| ())
        }
        MaxMarketOrderNtls
        | AllPerpMetas
        | ExchangeStatus
        | PerpDexs
        | OutcomeMeta
        | SpotPairDeployAuctionStatus
        | PerpDeployAuctionStatus
        | ValidatorL1Votes
        | AllBorrowLendReserveStates
        | PerpCategories
        | PerpConciseAnnotations
        | TokenConciseAnnotations
        | GossipPriorityAuctionStatus
        | OutcomeTemplates => Ok(()),
    }
}

/// #115 visitors 0x1fb58f0 and 0x1fba100 require a height flag and
/// both L4 selection flags. Only the L4 details flag defaults to false.
fn validate_file_snapshot_fields(body: &[u8]) -> Result<(), InfoHttpResponse> {
    // A repeated top-level `request` field is a serde duplicate-field
    // failure, not a first-value-wins dispatch on the first nested
    // enum -- the same rule every other declared payload field
    // (`outPath`, `includeHeightInOutput`, and the nested `type`/flags
    // below) already applies. Without this,
    // `{"type":"fileSnapshot","request":{"type":"referrerStates"},
    // "request":{"type":"bogus"},...}` validated as well-formed.
    if duplicate_object_key(body, "request") {
        return Err(invalid_deserialize_request());
    }
    let request = top_level_value(body, "request")
        .filter(|value| value.first() == Some(&b'{'))
        .ok_or_else(invalid_deserialize_request)?;
    // The nested enum deserializes like the top-level one: a
    // repeated `type` tag (or a repeated declared flag) is a
    // duplicate-field failure, not a first-value-wins dispatch.
    // `extract_top_level_string_field` alone keeps the first tag,
    // so `{"type":"referrerStates","type":"bogus"}` validated as
    // a well-formed request the node refuses.
    if duplicate_object_key(request, "type") {
        return Err(invalid_deserialize_request());
    }
    match extract_top_level_string_field(request, "type").as_deref() {
        Some("referrerStates") => {}
        Some("l4Snapshots") => {
            if ["includeUsers", "includeTriggerOrders", "includeL4Details", "coin"]
                .into_iter()
                .any(|key| duplicate_object_key(request, key))
            {
                return Err(invalid_deserialize_request());
            }
            extract_required_bool_field(request, "includeUsers")?;
            extract_required_bool_field(request, "includeTriggerOrders")?;
            extract_optional_bool_field(request, "includeL4Details")?;
            extract_optional_string_field(request, "coin")?;
        }
        _ => return Err(invalid_deserialize_request()),
    }
    extract_required_string_field(body, "outPath")?;
    extract_required_bool_field(body, "includeHeightInOutput")?;
    Ok(())
}

/// Whether the JSON object at the start of `body` repeats the
/// top-level key `target`. The slice may run past the object's
/// closing brace (it is the rest of the request body), so the scan
/// stops when the nesting depth returns to zero; keys of nested
/// objects and string values that merely look like keys do not
/// count. Keys are compared after JSON string decoding, so an
/// escaped spelling (`ty\u0070e`) still counts as `type`, exactly
/// as serde sees it.
fn duplicate_object_key(body: &[u8], target: &str) -> bool {
    let mut cursor = 0usize;
    while cursor < body.len() && matches!(body[cursor], b' ' | b'\t' | b'\n' | b'\r') {
        cursor += 1;
    }
    if body.get(cursor) != Some(&b'{') {
        return false;
    }
    let mut depth = 0usize;
    let mut seen = 0usize;
    let mut scratch = Vec::new();
    while cursor < body.len() {
        match body[cursor] {
            b'"' => {
                cursor += 1;
                scratch.clear();
                let key = match scan_json_string(body, &mut cursor, &mut scratch) {
                    Ok(ScanOutput::Borrowed(b) | ScanOutput::Scratch(b)) => b.to_vec(),
                    Err(_) => return false,
                };
                let mut after = cursor;
                while after < body.len()
                    && matches!(body[after], b' ' | b'\t' | b'\n' | b'\r')
                {
                    after += 1;
                }
                if depth == 1 && body.get(after) == Some(&b':') && key == target.as_bytes() {
                    seen += 1;
                    if seen > 1 {
                        return true;
                    }
                }
            }
            b'{' | b'[' => {
                depth += 1;
                cursor += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                cursor += 1;
                if depth == 0 {
                    return false;
                }
            }
            _ => cursor += 1,
        }
    }
    false
}

fn extract_required_user_address(body: &[u8]) -> Result<[u8; 20], InfoHttpResponse> {
    extract_required_address_field(body, "user")
}

fn extract_required_address_field(body: &[u8], field: &str) -> Result<[u8; 20], InfoHttpResponse> {
    extract_optional_address_field(body, field)?.ok_or_else(invalid_deserialize_request)
}

fn extract_optional_address_field(
    body: &[u8],
    field: &str,
) -> Result<Option<[u8; 20]>, InfoHttpResponse> {
    // A repeated declared address field (`leader` on `vaultSummaries`,
    // `user` on `userVaultEquities`) is a serde duplicate-field failure,
    // not a first-value-wins query for the first address -- the same
    // rule `validate_file_snapshot_fields` applies to repeated flags.
    if duplicate_object_key(body, field) {
        return Err(invalid_deserialize_request());
    }
    let Some(text) = extract_optional_string_field(body, field)? else {
        return Ok(None);
    };
    parse_info_address(&text).map(Some).ok_or_else(invalid_deserialize_request)
}

/// Extract a required top-level JSON string field (`coin`, `venue`,
/// and the `dex` of `perpDexLimits`/`perpDexStatus`).
/// These variants declare the field as a plain string, so a missing or
/// non-string value is a deserialize failure like a missing `user` or
/// `token`; defaulting to `""` would silently answer a query for the
/// empty coin/venue with a 200 instead.
fn extract_required_string_field(body: &[u8], field: &str) -> Result<String, InfoHttpResponse> {
    // A repeated declared string field (`coin`, `venue`, `dex`,
    // `outPath`) is a serde duplicate-field failure, not a
    // first-value-wins query -- the same rule the numeric, address,
    // and bool extractors already apply. Without this,
    // `{"type":"perpDexLimits","dex":"abc","dex":"xyz"}` answered
    // 200 for the first dex.
    if duplicate_object_key(body, field) {
        return Err(invalid_deserialize_request());
    }
    extract_top_level_string_field(body, field).ok_or_else(invalid_deserialize_request)
}

/// Whether `value` is exactly the JSON token `token`, not a longer bare
/// word that merely starts with it (`nullx`, `trueish`).
fn is_exact_json_token(value: &[u8], token: &[u8]) -> bool {
    value.starts_with(token)
        && matches!(
            value.get(token.len()),
            None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
        )
}

/// The seven defaulted DEX fields are plain strings in #115. Omission
/// yields the empty name. A present value goes through 0x211ef80,
/// including JSON null, which fails at 0x200df20.
fn extract_defaulted_dex(body: &[u8]) -> Result<String, InfoHttpResponse> {
    if top_level_value(body, "dex").is_none() {
        return Ok(String::new());
    }
    extract_required_string_field(body, "dex")
}

/// Nullable string representations, including optional address fields.
fn extract_optional_string_field(
    body: &[u8],
    field: &str,
) -> Result<Option<String>, InfoHttpResponse> {
    let Some(value) = top_level_value(body, field) else {
        return Ok(None);
    };
    if is_exact_json_token(value, b"null") {
        return Ok(None);
    }
    extract_top_level_string_field(body, field)
        .map(Some)
        .ok_or_else(invalid_deserialize_request)
}

fn extract_required_bool_field(body: &[u8], field: &str) -> Result<bool, InfoHttpResponse> {
    extract_optional_bool_field(body, field)?.ok_or_else(invalid_deserialize_request)
}

/// Only an absent flag may use a default. A present flag must be true or false.
fn extract_optional_bool_field(body: &[u8], field: &str) -> Result<Option<bool>, InfoHttpResponse> {
    // A repeated declared bool field (`only_use_db` on
    // `settledOutcome`/`settledQuestion`) is a serde duplicate-field
    // failure, not a first-value-wins query -- the same rule the
    // numeric and address extractors above already apply. Without
    // this, `{"type":"settledOutcome","outcome":1,"only_use_db":true,
    // "only_use_db":false}` answered 200 for the first flag.
    if duplicate_object_key(body, field) {
        return Err(invalid_deserialize_request());
    }
    let Some(value) = top_level_value(body, field) else {
        return Ok(None);
    };
    if is_exact_json_token(value, b"true") {
        Ok(Some(true))
    } else if is_exact_json_token(value, b"false") {
        Ok(Some(false))
    } else {
        Err(invalid_deserialize_request())
    }
}

/// Extract a top-level JSON string field using node #115's strict `node115-json-string-scanner`.
pub fn extract_top_level_string_field(body: &[u8], target_key: &str) -> Option<String> {
    let value = top_level_value(body, target_key)?;
    if value.first() != Some(&b'"') {
        return None;
    }
    let mut scratch = Vec::new();
    let mut cursor = 1;
    let bytes = match scan_json_string(value, &mut cursor, &mut scratch).ok()? {
        ScanOutput::Borrowed(b) | ScanOutput::Scratch(b) => b.to_vec(),
    };
    String::from_utf8(bytes).ok()
}

/// Extract an unsigned integer top-level JSON field (e.g., `token`, `id`, `outcome`, `question`).
pub fn extract_top_level_u64_field(body: &[u8], target_key: &str) -> Option<u64> {
    // A repeated declared field is a serde duplicate-field failure,
    // not a first-value-wins query: `{"type":"settledOutcome",
    // "outcome":1,"outcome":2}` must not answer for outcome 1.
    // Same rule `validate_file_snapshot_fields` already applies to
    // its nested flags; `duplicate_object_key` compares keys after
    // JSON decoding and ignores nested repeats.
    if duplicate_object_key(body, target_key) {
        return None;
    }
    let value = top_level_value(body, target_key)?;
    let end = value
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(value.len());
    if end == 0 || (end > 1 && value[0] == b'0') {
        return None;
    }
    // The digits must be the whole JSON number: a fraction, exponent or
    // trailing junk (`1.5`, `1e3`, `12abc`) is not a u64 field, and
    // returning the digit prefix silently queries token/id 1 or 12.
    match value.get(end) {
        None | Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r') => {}
        Some(_) => return None,
    }
    std::str::from_utf8(&value[..end]).ok()?.parse().ok()
}

// The remaining u64 token request fields retain their high bits. Those snapshot
// maps index u32 keys, so a wider request cannot select any local entry.
fn lookup_numeric<T>(map: &BTreeMap<u32, T>, id: u64) -> Option<&T> {
    map.get(&u32::try_from(id).ok()?)
}

// #115, 0x2f07444. The numeric-field variants and the required
// string-field variants (`coin`, `venue`) all fail deserialization
// the same way when their field is missing or mistyped.
fn invalid_deserialize_request() -> InfoHttpResponse {
    InfoHttpResponse {
        status: 422,
        body: "Failed to deserialize the JSON body into the target type".to_string(),
    }
}

fn top_level_value<'a>(body: &'a [u8], target_key: &str) -> Option<&'a [u8]> {
    let mut cursor = 0usize;
    while cursor < body.len() && matches!(body[cursor], b' ' | b'\t' | b'\n' | b'\r') {
        cursor += 1;
    }
    if body.get(cursor) != Some(&b'{') {
        return None;
    }
    cursor += 1;
    let mut scratch = Vec::new();
    let mut depth = 0usize;
    while cursor < body.len() {
        while cursor < body.len() && matches!(body[cursor], b' ' | b'\t' | b'\n' | b'\r' | b',') {
            cursor += 1;
        }
        match body.get(cursor)? {
            b'}' if depth == 0 => return None,
            b'"' if depth == 0 => {
                cursor += 1;
                scratch.clear();
                let key = match scan_json_string(body, &mut cursor, &mut scratch).ok()? {
                    ScanOutput::Borrowed(b) | ScanOutput::Scratch(b) => b.to_vec(),
                };
                while cursor < body.len() && matches!(body[cursor], b' ' | b'\t' | b'\n' | b'\r') {
                    cursor += 1;
                }
                if body.get(cursor) != Some(&b':') {
                    return None;
                }
                cursor += 1;
                while cursor < body.len() && matches!(body[cursor], b' ' | b'\t' | b'\n' | b'\r') {
                    cursor += 1;
                }
                if key == target_key.as_bytes() {
                    return body.get(cursor..);
                }
                // Skip non-matching value
                match body.get(cursor)? {
                    b'"' => {
                        cursor += 1;
                        scratch.clear();
                        let _ = scan_json_string(body, &mut cursor, &mut scratch).ok()?;
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        cursor += 1;
                    }
                    _ => {
                        while cursor < body.len()
                            && !matches!(body[cursor], b',' | b'}' | b']')
                        {
                            cursor += 1;
                        }
                    }
                }
            }
            b'"' => {
                cursor += 1;
                scratch.clear();
                let _ = scan_json_string(body, &mut cursor, &mut scratch).ok()?;
            }
            b'{' | b'[' => {
                depth += 1;
                cursor += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                cursor += 1;
            }
            _ => cursor += 1,
        }
    }
    None
}

// 0x26fa2a0 checks the byte width before 0x2eabce0 skips whitespace.
// Only complete pairs are stored in the zeroed destination.
fn parse_info_address(text: &str) -> Option<[u8; 20]> {
    let payload = text.strip_prefix("0x").unwrap_or(text);
    if payload.len() != 40 {
        return None;
    }
    let mut out = [0u8; 20];
    let mut high = 0;
    let digits = payload
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
    for (i, byte) in digits.enumerate() {
        let nibble = hex_nibble(byte)?;
        if i % 2 == 0 {
            high = nibble << 4;
        } else {
            out[i / 2] = high | nibble;
        }
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_0x_addr(addr: &[u8; 20]) -> String {
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for &b in addr {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod required_string_field_tests {
    use super::*;

    #[test]
    fn missing_or_non_string_coin_and_venue_are_deserialize_errors() {
        for (body, field) in [
            (&br#"{"type":"perpAnnotation"}"#[..], "coin"),
            (&br#"{"type":"perpAnnotation","coin":123}"#[..], "coin"),
            (&br#"{"type":"perpAnnotation","coin":null}"#[..], "coin"),
            (&br#"{"type":"outcomeDeployerLimits"}"#[..], "venue"),
            (&br#"{"type":"outcomeDeployerLimits","venue":true}"#[..], "venue"),
        ] {
            let err = extract_required_string_field(body, field).unwrap_err();
            assert_eq!(err.status, 422, "{field} in {}", String::from_utf8_lossy(body));
            assert_eq!(
                err.body,
                "Failed to deserialize the JSON body into the target type"
            );
        }
        assert_eq!(
            extract_required_string_field(br#"{"type":"perpAnnotation","coin":"BTC"}"#, "coin")
                .unwrap(),
            "BTC"
        );
        // An explicitly empty string is present and typed, so it passes
        // extraction exactly as before; only absence/mistyping fails.
        assert_eq!(
            extract_required_string_field(br#"{"coin":""}"#, "coin").unwrap(),
            ""
        );
    }
}

#[cfg(test)]
mod web_data_user_tests {
    use super::*;

    #[test]
    fn web_data_3_requires_a_user_address() {
        for body in [
            &br#"{"type":"webData3"}"#[..],
            br#"{"type":"webData3","user":123}"#,
            br#"{"type":"webData3","user":null}"#,
            br#"{"type":"webData3","user":"0x1234"}"#,
        ] {
            let err = validate_request_fields(InfoRequestKind::WebData3, body).unwrap_err();
            assert_eq!(err.status, 422, "{}", String::from_utf8_lossy(body));
        }
        let mut expected = [0u8; 20];
        expected[19] = 1;
        assert_eq!(
            extract_required_user_address(
                br#"{"type":"webData3","user":"0x0000000000000000000000000000000000000001"}"#
            )
            .unwrap(),
            expected
        );
    }
}

#[cfg(test)]
mod optional_field_tests {
    use super::*;
    use crate::request::parse_info_request_kind;

    #[test]
    fn mistyped_dex_is_a_deserialize_error() {
        for body in [
            &br#"{"type":"perpDexLimits","dex":123}"#[..],
            &br#"{"type":"perpDexStatus","dex":true}"#[..],
            &br#"{"type":"marginTable","dex":{},"id":1}"#[..],
            &br#"{"type":"perpDexLimits","dex":["perp"]}"#[..],
        ] {
            let kind = parse_info_request_kind(body).unwrap();
            let err = validate_request_fields(kind, body).unwrap_err();
            assert_eq!(err.status, 422, "{}", String::from_utf8_lossy(body));
            assert_eq!(
                err.body,
                "Failed to deserialize the JSON body into the target type"
            );
        }
        assert_eq!(extract_defaulted_dex(br#"{"type":"meta"}"#).unwrap(), "");
        assert_eq!(
            extract_defaulted_dex(br#"{"type":"meta","dex":null}"#).unwrap_err().status,
            422
        );
        assert_eq!(
            extract_defaulted_dex(br#"{"type":"meta","dex":"perp"}"#).unwrap(),
            "perp"
        );
    }

    #[test]
    fn mistyped_dex_on_the_remaining_dex_kinds_is_a_deserialize_error() {
        for body in [
            &br#"{"type":"meta","dex":123}"#[..],
            br#"{"type":"clearinghouseState","user":"0x0000000000000000000000000000000000000001","dex":true}"#,
            br#"{"type":"openOrders","user":"0x0000000000000000000000000000000000000001","dex":{}}"#,
            br#"{"type":"frontendOpenOrders","user":"0x0000000000000000000000000000000000000001","dex":["perp"]}"#,
            br#"{"type":"subAccounts","user":"0x0000000000000000000000000000000000000001","dex":1.5}"#,
            br#"{"type":"perpsAtOpenInterestCap","dex":123}"#,
        ] {
            let kind = parse_info_request_kind(body).unwrap();
            let err = validate_request_fields(kind, body).unwrap_err();
            assert_eq!(err.status, 422, "{}", String::from_utf8_lossy(body));
            assert_eq!(
                err.body,
                "Failed to deserialize the JSON body into the target type"
            );
        }
        for body in [
            &br#"{"type":"meta"}"#[..],
            br#"{"type":"meta","dex":""}"#,
            br#"{"type":"meta","dex":"perp"}"#,
        ] {
            assert!(extract_defaulted_dex(body).is_ok());
        }
    }

    #[test]
    fn mistyped_optional_bool_is_a_deserialize_error_not_an_ignored_flag() {
        for (body, field) in [
            (&br#"{"type":"spotMeta","includeDebugDetails":"true"}"#[..], "includeDebugDetails"),
            (&br#"{"type":"spotMeta","includeDebugDetails":1}"#[..], "includeDebugDetails"),
            (
                &br#"{"type":"settledOutcome","outcome":1,"only_use_db":"false"}"#[..],
                "only_use_db",
            ),
            (
                &br#"{"type":"spotClearinghouseState","ignorePortfolioMargin":{}}"#[..],
                "ignorePortfolioMargin",
            ),
        ] {
            let err = extract_optional_bool_field(body, field).unwrap_err();
            assert_eq!(err.status, 422, "{field} in {}", String::from_utf8_lossy(body));
            assert_eq!(
                err.body,
                "Failed to deserialize the JSON body into the target type"
            );
        }
        assert_eq!(
            extract_optional_bool_field(br#"{"type":"spotMeta"}"#, "includeDebugDetails")
                .unwrap(),
            None
        );
        assert_eq!(
            extract_optional_bool_field(
                br#"{"type":"spotMeta","includeDebugDetails":null}"#,
                "includeDebugDetails"
            )
            .unwrap_err()
            .status,
            422
        );
        assert_eq!(
            extract_optional_bool_field(
                br#"{"type":"spotMeta","includeDebugDetails":true}"#,
                "includeDebugDetails"
            )
            .unwrap(),
            Some(true)
        );
        assert_eq!(
            extract_optional_bool_field(
                br#"{"type":"settledQuestion","question":1,"only_use_db":false}"#,
                "only_use_db"
            )
            .unwrap(),
            Some(false)
        );
    }
}

#[cfg(test)]
mod file_snapshot_field_tests {
    use super::*;

    #[test]
    fn missing_or_mistyped_file_snapshot_fields_are_deserialize_errors() {
        for body in [
            &br#"{"type":"fileSnapshot","includeHeightInOutput":false}"#[..],
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":"l4Snapshots","outPath":"x"}"#,
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"bogus"},"outPath":"x"}"#,
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{},"outPath":"x"}"#,
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"referrerStates"}}"#,
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"referrerStates"},"outPath":123}"#,
            br#"{"type":"fileSnapshot","request":{"type":"referrerStates"},"outPath":"x","includeHeightInOutput":"yes"}"#,
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"l4Snapshots","includeTriggerOrders":false,"includeUsers":"yes"},"outPath":"x"}"#,
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"l4Snapshots","includeUsers":true,"includeTriggerOrders":1},"outPath":"x"}"#,
            br#"{"type":"fileSnapshot","request":{"type":"l4Snapshots"},"outPath":"x","includeHeightInOutput":null}"#,
            br#"{"type":"fileSnapshot","request":{"type":"referrerStates"},"outPath":"x"}"#,
            br#"{"type":"fileSnapshot","request":{"type":"l4Snapshots","includeUsers":true},"outPath":"x","includeHeightInOutput":false}"#,
        ] {
            let err = validate_file_snapshot_fields(body).unwrap_err();
            assert_eq!(err.status, 422, "{}", String::from_utf8_lossy(body));
            assert_eq!(
                err.body,
                "Failed to deserialize the JSON body into the target type"
            );
        }
        // Well-formed bodies keep passing validation exactly as before.
        for body in [
            &br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"referrerStates"},"outPath":"x"}"#[..],
            br#"{"type":"fileSnapshot","request":{"type":"l4Snapshots","includeUsers":true,"includeTriggerOrders":false},"outPath":"x","includeHeightInOutput":true}"#,
        ] {
            assert!(
                validate_file_snapshot_fields(body).is_ok(),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn duplicate_nested_file_snapshot_keys_are_deserialize_errors() {
        for body in [
            &br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"referrerStates","type":"bogus"},"outPath":"x"}"#[..],
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"l4Snapshots","includeUsers":true,"includeTriggerOrders":false,"type":"l4Snapshots"},"outPath":"x"}"#,
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"l4Snapshots","includeTriggerOrders":false,"includeUsers":true,"includeUsers":false},"outPath":"x"}"#,
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"l4Snapshots","includeUsers":true,"includeTriggerOrders":true,"includeTriggerOrders":true},"outPath":"x"}"#,
            // The top-level `request` field itself, repeated (also
            // under an escaped spelling), is a duplicate field.
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"referrerStates"},"request":{"type":"bogus"},"outPath":"x"}"#,
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"referrerStates"},"requ\u0065st":{"type":"referrerStates"},"outPath":"x"}"#,
        ] {
            let err = validate_file_snapshot_fields(body).unwrap_err();
            assert_eq!(err.status, 422, "{}", String::from_utf8_lossy(body));
            assert_eq!(
                err.body,
                "Failed to deserialize the JSON body into the target type"
            );
        }
        // A nested object repeating the name, and a string value
        // that merely looks like a key, are not duplicates.
        for body in [
            &br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"l4Snapshots","includeTriggerOrders":false,"includeUsers":true},"outPath":"type"}"#[..],
            br#"{"type":"fileSnapshot","includeHeightInOutput":false,"request":{"type":"referrerStates","note":{"type":"x","type":"y"}},"outPath":"x"}"#,
        ] {
            assert!(
                validate_file_snapshot_fields(body).is_ok(),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }
}

#[cfg(test)]
mod perp_dex_required_dex_tests {
    use super::*;

    #[test]
    fn missing_or_null_dex_on_perp_dex_limits_and_status_is_a_deserialize_error() {
        // Node #115 declares `dex: String` (no default) for both
        // kinds -- see `src/hl-node/src/info_request.rs` and its
        // required-members table -- so a body without `dex`, or
        // with `dex: null`, never reaches the handler. Treating it
        // as the optional `dex` of `meta` answered both with a
        // 200 for the empty dex instead.
        for (kind, body) in [
            (InfoRequestKind::PerpDexLimits, &br#"{"type":"perpDexLimits"}"#[..]),
            (InfoRequestKind::PerpDexLimits, br#"{"type":"perpDexLimits","dex":null}"#),
            (InfoRequestKind::PerpDexStatus, br#"{"type":"perpDexStatus"}"#),
            (InfoRequestKind::PerpDexStatus, br#"{"type":"perpDexStatus","dex":null}"#),
        ] {
            let err = validate_request_fields(kind, body).unwrap_err();
            assert_eq!(err.status, 422, "{}", String::from_utf8_lossy(body));
            assert_eq!(
                err.body,
                "Failed to deserialize the JSON body into the target type"
            );
        }
        // A present string -- including the empty main-DEX name --
        // still validates exactly as before.
        for (kind, body) in [
            (InfoRequestKind::PerpDexLimits, &br#"{"type":"perpDexLimits","dex":""}"#[..]),
            (InfoRequestKind::PerpDexStatus, br#"{"type":"perpDexStatus","dex":"hip3"}"#),
        ] {
            assert!(validate_request_fields(kind, body).is_ok());
        }
    }
}

#[cfg(test)]
mod duplicate_u64_field_tests {
    use super::*;

    #[test]
    fn duplicate_numeric_field_is_a_deserialize_error() {
        for (kind, body) in [
            (InfoRequestKind::SettledOutcome, &br#"{"type":"settledOutcome","outcome":1,"outcome":2}"#[..]),
            (InfoRequestKind::SettledQuestion, br#"{"type":"settledQuestion","question":1,"questio\u006e":2}"#),
            (InfoRequestKind::TokenAnnotation, br#"{"type":"tokenAnnotation","token":1,"token":2}"#),
            (InfoRequestKind::Aqav2InterestHistory, br#"{"type":"aqav2InterestHistory","token":1,"token":1}"#),
            (InfoRequestKind::MarginTable, br#"{"type":"marginTable","id":1,"id":2}"#),
        ] {
            let err = validate_request_fields(kind, body).unwrap_err();
            assert_eq!(err.status, 422, "{}", String::from_utf8_lossy(body));
        }
        // Single field, nested repeat, and key-like string value still validate.
        for (kind, body) in [
            (InfoRequestKind::SettledOutcome, &br#"{"type":"settledOutcome","outcome":1}"#[..]),
            (InfoRequestKind::SettledOutcome, br#"{"type":"settledOutcome","outcome":1,"note":{"outcome":2}}"#),
            (InfoRequestKind::TokenAnnotation, br#"{"type":"tokenAnnotation","token":1,"note":"token"}"#),
        ] {
            assert!(validate_request_fields(kind, body).is_ok(), "{}", String::from_utf8_lossy(body));
        }
        assert_eq!(extract_top_level_u64_field(br#"{"outcome":7}"#, "outcome"), Some(7));
        assert_eq!(extract_top_level_u64_field(br#"{"outcome":7,"outcome":8}"#, "outcome"), None);
    }
}

#[cfg(test)]
mod duplicate_address_field_tests {
    use super::*;

    #[test]
    fn duplicate_leader_or_user_is_a_deserialize_error() {
        for (kind, body) in [
            (
                InfoRequestKind::VaultSummaries,
                &br#"{"type":"vaultSummaries","leader":"0x0000000000000000000000000000000000000001","leader":"0x0000000000000000000000000000000000000002"}"#[..],
            ),
            (
                InfoRequestKind::VaultSummaries,
                br#"{"type":"vaultSummaries","leader":null,"lead\u0065r":"0x0000000000000000000000000000000000000001"}"#,
            ),
            (
                InfoRequestKind::UserVaultEquities,
                br#"{"type":"userVaultEquities","user":"0x0000000000000000000000000000000000000001","user":"0x0000000000000000000000000000000000000002"}"#,
            ),
        ] {
            let err = validate_request_fields(kind, body).unwrap_err();
            assert_eq!(err.status, 422, "{}", String::from_utf8_lossy(body));
            assert_eq!(
                err.body,
                "Failed to deserialize the JSON body into the target type"
            );
        }
        // A single address, a nested object repeating the name, and a
        // string value that merely looks like the key are not duplicates.
        for (kind, body) in [
            (
                InfoRequestKind::VaultSummaries,
                &br#"{"type":"vaultSummaries","leader":"0x0000000000000000000000000000000000000001"}"#[..],
            ),
            (
                InfoRequestKind::VaultSummaries,
                br#"{"type":"vaultSummaries","note":{"leader":"x","leader":"y"}}"#,
            ),
            (
                InfoRequestKind::UserVaultEquities,
                br#"{"type":"userVaultEquities","user":"0x0000000000000000000000000000000000000001","note":"user"}"#,
            ),
        ] {
            assert!(
                validate_request_fields(kind, body).is_ok(),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }
}

#[cfg(test)]
mod duplicate_bool_field_tests {
    use super::*;

    #[test]
    fn duplicate_bool_field_is_a_deserialize_error() {
        for (kind, body) in [
            (InfoRequestKind::SettledOutcome, &br#"{"type":"settledOutcome","outcome":1,"only_use_db":true,"only_use_db":false}"#[..]),
            (InfoRequestKind::SettledQuestion, br#"{"type":"settledQuestion","question":1,"only_use_db":false,"only_use_\u0064b":true}"#),
            (InfoRequestKind::SpotMeta, br#"{"type":"spotMeta","includeDebugDetails":true,"includeDebugDetails":true}"#),
        ] {
            let err = validate_request_fields(kind, body).unwrap_err();
            assert_eq!(err.status, 422, "{}", String::from_utf8_lossy(body));
            assert_eq!(
                err.body,
                "Failed to deserialize the JSON body into the target type"
            );
        }
        // Single flag, nested repeat, and key-like string value still validate.
        for (kind, body) in [
            (InfoRequestKind::SettledOutcome, &br#"{"type":"settledOutcome","outcome":1,"only_use_db":true}"#[..]),
            (InfoRequestKind::SettledOutcome, br#"{"type":"settledOutcome","outcome":1,"note":{"only_use_db":true,"only_use_db":false}}"#),
            (InfoRequestKind::SpotMeta, br#"{"type":"spotMeta","note":"includeDebugDetails"}"#),
        ] {
            assert!(validate_request_fields(kind, body).is_ok(), "{}", String::from_utf8_lossy(body));
        }
    }
}

#[cfg(test)]
mod duplicate_string_field_tests {
    use super::*;

    #[test]
    fn duplicate_string_field_is_a_deserialize_error() {
        for (kind, body) in [
            (InfoRequestKind::PerpDexLimits, &br#"{"type":"perpDexLimits","dex":"abc","dex":"xyz"}"#[..]),
            (InfoRequestKind::PerpDexStatus, br#"{"type":"perpDexStatus","dex":"","d\u0065x":"abc"}"#),
            (InfoRequestKind::Meta, br#"{"type":"meta","dex":"abc","dex":"xyz"}"#),
            (InfoRequestKind::PerpAnnotation, br#"{"type":"perpAnnotation","coin":"BTC","coin":"ETH"}"#),
            (InfoRequestKind::OutcomeDeployerLimits, br#"{"type":"outcomeDeployerLimits","venue":"a","venue":"b"}"#),
        ] {
            let err = validate_request_fields(kind, body).unwrap_err();
            assert_eq!(err.status, 422, "{}", String::from_utf8_lossy(body));
            assert_eq!(
                err.body,
                "Failed to deserialize the JSON body into the target type"
            );
        }
        // Single field, nested repeat, and key-like string value still validate.
        for (kind, body) in [
            (InfoRequestKind::PerpDexLimits, &br#"{"type":"perpDexLimits","dex":"abc"}"#[..]),
            (InfoRequestKind::PerpAnnotation, br#"{"type":"perpAnnotation","coin":"BTC","note":{"coin":"ETH"}}"#),
            (InfoRequestKind::Meta, br#"{"type":"meta","note":"dex"}"#),
        ] {
            assert!(validate_request_fields(kind, body).is_ok(), "{}", String::from_utf8_lossy(body));
        }
    }
}
