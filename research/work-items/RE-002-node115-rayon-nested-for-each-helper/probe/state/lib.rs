//! Upstream crate for the node 115 deficit scan (MIT, independently authored).
//! It holds the margin modules and UserState::margin_deficits (node 115 0x3beb390) as the
//! existing sources of src/clearinghouse and src/node115-risk-available-margin, included
//! unchanged by path, so the downstream fold calls margin_deficits directly. It also
//! instantiates Vec::push for (user, deficits) rows, so rustc shares that growth path with the
//! downstream fold, which then calls it through the GOT as node 115 does (0x64e8c98).
#![forbid(unsafe_code)]
#[path = "../../../../../src/clearinghouse/src/margin_tiers.rs"]
pub mod margin_tiers;
#[path = "../../../../../src/clearinghouse/src/margin_resolver.rs"]
pub mod margin_resolver;
#[path = "../../../../../src/clearinghouse/src/margin_user_state.rs"]
pub mod margin_user_state;
#[path = "../../../../../src/clearinghouse/src/position_summary.rs"]
pub mod position_summary;
#[path = "../../../../../src/node115-risk-available-margin/src/am.rs"]
pub mod am;

/// The 20-byte user key.
pub type User = [u8; 20];

/// Stand-in for the per-user state stored in the accounts map. am::UserState is 0x50 bytes;
/// node 115 strides the map entries by 0x98 with the user key at +0x80, so the stored value is
/// 0x78 bytes. The unmodelled 0x28 bytes are padding here (layout inferred, contents unknown).
#[repr(C)]
pub struct Account {
    pub state: am::UserState,
    pub rest: [u64; 5],
}

/// Appends one row: the user, then that user's deficits.
pub fn push_row(list: &mut Vec<(User, Vec<am::Deficit>)>, row: (User, Vec<am::Deficit>)) {
    list.push(row)
}
