//! Integrated node #115 exchange orchestration crate.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

#![forbid(unsafe_code)]

pub mod annotation;
pub mod aqav2;
pub mod backstop_order;
pub mod backstop_trading;
pub mod backstop_withdrawal;
pub mod begin_block;
pub mod bole_liquidation;
pub mod bole_position;
pub mod bole_reserve;
pub mod borrow_lend_step;
pub mod builder_fees;
pub mod clock;
pub mod end_block;
pub mod funding_events;
pub mod funding_settlement;
pub mod global_actions;
pub mod hard_policy;
pub mod global_vote;
pub mod halt;
pub mod liquidation_plan;
pub mod liquidation_scan;
pub mod liquidation_step;
pub mod liquidation_trades;
pub mod liquidation_transfer;
pub mod margin_acceptance;
pub mod oracle_refresh;
pub mod orchestrator;
pub mod outcome;
pub mod outcome_orders;
pub mod perp_activation;
pub mod perp_append;
pub mod perp_batch;
pub mod perp_caps;
pub mod perp_distribution;
pub mod perp_fill_fees;
pub mod perp_fill_margin;
pub mod perp_fill_positions;
pub mod perp_fill_priority;
pub mod perp_fill_size;
mod perp_ledgers;
pub mod perp_match_entry;
pub mod perp_match_fees;
pub mod perp_match_size;
pub mod perp_modify;
pub mod perp_order_ids;
pub mod perp_pretrade;
pub mod perp_reduce_queue;
pub mod perp_remainder;
pub mod perp_removal;
pub mod perp_retry;
pub mod perp_status;
pub mod perp_stored_scan;
pub mod perp_stored_status;
pub mod perp_rest_risk;
pub mod perp_sweep;
pub mod perp_trade_limits;
pub mod perp_trigger_cleanup;
pub mod perp_trailing;
pub mod perp_trigger_store;
pub mod placement;
pub mod placement_accounts;
pub mod placement_gate;
pub mod priority;
pub mod priority_debit;
pub mod question_settlement;
pub mod reserve_vote;
pub mod resting_priority;
pub mod set_bole;
pub mod spot_adjusted;
pub mod spot_append;
pub mod spot_batch;
pub mod spot_book_entry;
pub mod spot_book_replies;
pub mod spot_borrow;
pub mod spot_consumer;
pub mod spot_cost_basis;
pub mod spot_credit;
pub mod spot_deploy;
pub mod spot_dust;
pub mod spot_dust_gather;
pub mod spot_fees;
pub mod spot_fill;
pub mod spot_fill_events;
pub mod spot_fill_size;
pub mod spot_match_size;
pub mod spot_modify;
pub mod spot_orders;
pub mod spot_outcome_fees;
pub mod spot_paired_plan;
pub mod spot_paired_scan;
pub mod spot_placement_events;
pub mod spot_preprocess;
pub mod spot_pretrade;
pub mod spot_remainder;
pub mod spot_removal;
pub mod spot_rest_risk;
pub mod spot_routing;
pub mod spot_settlement;
pub mod spot_status;
pub mod spot_sweep;
pub mod spot_system_order;
pub mod spot_system_sweep;
pub mod stake_requirement;
pub mod token_scaling;
pub mod trading;
pub mod validator_register;

pub use action_dispatch;
pub use action_wire;
pub use clearinghouse;
pub use dex_registry;
pub use l1_shared;
pub use node115_assets as assets;
pub use node115_bole_record_bound as bole_record_bound;
pub use node115_bole_reserve_reply as bole_reserve_reply;
pub use node115_bole_user_reply as bole_user_reply;
pub use node115_element_builder as reserve_config;
pub use node115_fees as fees;
pub use node115_funding_premium as funding_premium;
pub use node115_funding_rate as funding_rate;
pub use node115_funding_read_reset as funding_read_reset;
pub use node115_funding_settlement_user as funding_settlement_user;
pub use node115_modify_window_admission as modify_window_admission;
pub use node115_orderbook as orderbook;
pub use vaults;

/// Pinned SHA-256 digest of Linux x86-64 node #115 (`artifacts/node/115/hl-node`).
pub const TARGET_SHA256: &str =
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301";

/// 20-byte account address.
pub type Address = [u8; 20];
