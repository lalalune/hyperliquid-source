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
pub mod builder_fees;
pub mod clock;
pub mod end_block;
pub mod funding_settlement;
pub mod global_actions;
pub mod global_vote;
pub mod halt;
pub mod margin_acceptance;
pub mod orchestrator;
pub mod outcome;
pub mod outcome_orders;
pub mod perp_caps;
pub mod perp_fill_size;
pub mod perp_match_entry;
pub mod perp_match_size;
pub mod perp_order_ids;
pub mod perp_pretrade;
pub mod perp_rest_risk;
pub mod perp_trade_limits;
pub mod placement;
pub mod placement_accounts;
pub mod placement_gate;
pub mod priority;
pub mod priority_debit;
pub mod reserve_vote;
pub mod resting_priority;
pub mod set_bole;
pub mod spot_deploy;
pub mod spot_orders;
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
