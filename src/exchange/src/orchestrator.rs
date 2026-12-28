//! Top-level L1 `Exchange` state orchestrator wiring actions, DEX registry,
//! clearinghouse risk, orderbooks, fees, vaults, funding, and L1 shared state.

use std::collections::{BTreeMap, BTreeSet};

use action_dispatch::router::{route_action, RouterArm};
use dex_registry::registry::DexRegistry;
use l1_shared::{
    agent_erase::State as AgentState,
    nonce_set::{NonceReject, NonceRing},
};
use node115_assets::{PerpAsset, PerpMeta, SpotMeta};
use node115_fees::credit::FeeLedger;
use node115_orderbook::Books;

use crate::Address;

/// Per-DEX clearinghouse state held inside [`Exchange::dex_registry`].
#[derive(Clone, Debug, Default)]
pub struct PerpDexClearinghouse {
    /// 0x421a8b0 scans the universe and reads the PDI on this row.
    pub perp_meta: PerpMeta,
    /// Token ID at clearinghouse +0x58 used by 0x2c2ebc0.
    pub quote_token: node115_assets::Token,
    /// Main clearinghouse +0x4c0, set by VoteGlobalAction q.
    pub bridge2_withdraw_fee: u64,
    /// Global perpetual asset indices in the set at row +0x4c8.
    pub halted_perps: BTreeSet<PerpAsset>,
    /// Per-DEX annotation map at +0x1e0 in the parallel 0x200-byte DEX row.
    pub annotations: BTreeMap<PerpAsset, crate::annotation::Annotation>,
    pub oracle_prices: Vec<i64>,
    /// Main PerpDex +0x168, funding_tracker.hl_only_perps. Vote n edits this set.
    pub hl_only_perps: BTreeSet<PerpAsset>,
    pub funding_samples: BTreeMap<u64, Vec<f64>>,
    pub last_funding_rates: BTreeMap<u64, f64>,
    pub funding: crate::funding_settlement::FundingLedger,
    pub margin: crate::margin_acceptance::MarginState,
    pub match_bands: BTreeMap<PerpAsset, crate::perp_match_entry::MatchBands>,
    /// Named DEX +0x408 and +0x3c0. None selects the fixed reduced schedule.
    pub fee_scales: Option<BTreeMap<PerpAsset, crate::l1_vote_apply::FeeScale>>,
    pub fill_fee_counters: crate::perp_fill_fees::FillFeeCounters,
    /// Named DEX +0x4e0. The main price is AccountState::vaults.price.
    pub hip3_fee_price: Option<f64>,
    pub order_caps: crate::perp_caps::OrderCapState,
    pub prices: crate::perp_prices::PerpPriceState,
    pub risk: crate::dex_risk::DexRisk,
}

/// Rust summary of rates distributed at the start of the current block.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EndBlockSummary {
    pub height: u64,
    pub updated_funding_rates: usize,
}

/// The pair at +0xb40/+0xb48 in 0x2c766e0 and 0x560dca0
/// (+0x16b0/+0x16b8 in 0x560dbb0).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NonceCounters {
    pub attempts: u64,
    pub successes: u64,
}

/// Integrated node #115 L1 Exchange state container.
pub struct Exchange {
    pub height: u64,
    pub block_time_ms: u64,
    pub(crate) updated_funding_rates: usize,
    pub spot_meta: SpotMeta,
    pub spot_orders: crate::spot_orders::SpotOrderState,
    /// Raw prices keyed by token at exchange +0x318.
    pub token_prices: BTreeMap<node115_assets::Token, u64>,
    /// `token_name_to_canonical_deployer` at exchange +0x338.
    pub canonical_deployers: BTreeMap<String, Address>,
    pub aqav2_roles: crate::aqav2::Aqav2Roles,
    /// `ta2` at exchange +0x398, by token.
    pub aqav2_tokens: BTreeMap<u64, crate::l1_vote_apply::Aqav2Token>,
    pub dex_registry: DexRegistry<PerpDexClearinghouse>,
    pub perp_books: Books<PerpAsset>,
    pub fee_ledger: FeeLedger,
    /// Address totals at +0x3898 in 0x2c289b0.
    pub priority_totals: BTreeMap<Address, crate::priority_debit::PriorityTotals>,
    /// Exchange +0xa58. None accepts an already refreshed level snapshot.
    pub priority_window_seconds: Option<f64>,
    pub nonces: BTreeMap<Address, NonceRing>,
    pub nonce_counters: NonceCounters,
    pub placement_counters: crate::placement_gate::PlacementCounters,
    /// Exchange +0x38. Seed from the input state before replay.
    pub next_order_id: u64,
    pub open_orders: crate::perp_match_entry::OpenOrderState,
    pub risk: crate::dex_risk::ExchangeRisk,
    pub end_state: crate::end_block::EndBlockState,
    pub global_settings: crate::global_actions::GlobalSettings,
    pub global_votes: crate::global_vote::GlobalVotes,
    pub outcome: crate::outcome::OutcomeState,
    pub agents: AgentState,
    pub display_names: BTreeMap<Address, String>,
    /// Owner records at +0x888, including users with an empty approval map.
    pub builder_approvals: BTreeMap<Address, BTreeMap<Address, u64>>,
    pub feature_flag_50: bool,
}

impl Default for Exchange {
    fn default() -> Self {
        Self::new()
    }
}

impl Exchange {
    pub fn new() -> Self {
        Self {
            height: 0,
            block_time_ms: 0,
            updated_funding_rates: 0,
            spot_meta: SpotMeta::default(),
            spot_orders: Default::default(),
            token_prices: BTreeMap::new(),
            canonical_deployers: BTreeMap::new(),
            aqav2_roles: Default::default(),
            aqav2_tokens: BTreeMap::new(),
            dex_registry: DexRegistry::new(),
            perp_books: Books::new(),
            fee_ledger: FeeLedger::default(),
            priority_totals: BTreeMap::new(),
            priority_window_seconds: None,
            nonces: BTreeMap::new(),
            nonce_counters: NonceCounters::default(),
            placement_counters: Default::default(),
            next_order_id: 0,
            open_orders: Default::default(),
            risk: Default::default(),
            end_state: Default::default(),
            global_settings: Default::default(),
            global_votes: Default::default(),
            outcome: Default::default(),
            agents: AgentState::default(),
            display_names: BTreeMap::new(),
            builder_approvals: BTreeMap::new(),
            feature_flag_50: false,
        }
    }

    /// Set the block clock without running periodic actions. For the
    /// funding guard use [`Self::begin_block_with_funding`].
    pub fn begin_block(&mut self, height: u64, block_time_ms: u64) {
        self.height = height;
        self.block_time_ms = block_time_ms;
        self.updated_funding_rates = 0;
    }

    /// Single-address path at 0x2706626, 0x5867ade and 0x586816e.
    pub fn admit_nonce(&mut self, signer: &Address, nonce: u64) -> Result<usize, NonceReject> {
        self.admit_nonce_for(signer, signer, nonce)
    }

    /// At 0x22ecc41 the 20-byte fields at +3 and +0x2b can differ.
    /// The first selects the window and the second owns the ring. As at
    /// 0x2c76722, a new entry survives even if admission then fails.
    /// The insertion position is returned for callers of the Rust API.
    pub fn admit_nonce_for(
        &mut self,
        window_address: &Address,
        ring_key: &Address,
        nonce: u64,
    ) -> Result<usize, NonceReject> {
        let counters = &mut self.nonce_counters;
        counters.attempts = counters.attempts.saturating_add(1);
        let ring = self.nonces.entry(*ring_key).or_default();
        let position = ring.admit(window_address, nonce, self.block_time_ms, None)?;
        counters.successes = counters.successes.saturating_add(1);
        Ok(position)
    }

    /// Routes an action tag through node #115's central 92-arm router (`0x2bda7c0`),
    /// returning the resolved arm metadata and handler output.
    pub fn dispatch_tag<H, R>(&mut self, tag: u64, handler: H) -> Option<(&'static RouterArm, R)>
    where
        H: FnOnce(&mut Self, &'static RouterArm) -> R,
    {
        let flag = self.feature_flag_50;
        let block_time_ms = self.block_time_ms;
        let out = route_action(
            tag,
            |_| flag,
            || {
                (
                    block_time_ms / 1_000,
                    ((block_time_ms % 1_000) * 1_000_000) as u32,
                )
            },
            |arm| handler(self, arm),
        )?;
        Some((out.arm, out.output))
    }

    /// Report this block's observations. Funding distribution is a
    /// begin-block operation. This does not run the end-block action router.
    pub fn end_block(&self) -> EndBlockSummary {
        EndBlockSummary {
            height: self.height,
            updated_funding_rates: self.updated_funding_rates,
        }
    }
}
