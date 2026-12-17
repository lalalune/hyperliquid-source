//! Clean-room harness for node 115 0x3beb700 (risk, issue 3916). MIT.
//! Reuses the clearinghouse margin modules so 0x448b800 is the same source that
//! RE-007-node115-position-summary compares.
#[path = "../../clearinghouse/src/margin_tiers.rs"]
pub mod margin_tiers;
#[path = "../../clearinghouse/src/margin_resolver.rs"]
pub mod margin_resolver;
#[path = "../../clearinghouse/src/margin_user_state.rs"]
pub mod margin_user_state;
#[path = "../../clearinghouse/src/position_summary.rs"]
pub mod position_summary;
pub mod am;
