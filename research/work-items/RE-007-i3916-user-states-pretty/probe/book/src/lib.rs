//! RE-007 / #3916 probe (project-authored, MIT): pretty JSON writer of the clearinghouse
//! UserStates struct, node #115 0x446b620 (compared). It extends the RE-006 / #3916 UserData
//! probe, whose open-order types are kept because UserStates holds an OpenOrderTracker.
//!
//! Observed in #115: keys user_to_state, users_with_positions, check_all_users_for_liquidatables,
//! asset_to_oi_szi, open_order_tracker and ar, in that order, with values at +0, +0xb0, +0xe0,
//! +0x90, +0x48 and +0xc8. Inferred: that field order is the declaration order, and rustc's
//! layout puts the fields at those offsets when asset_to_oi_szi is the node115 L1Map.
//! PerpUserState, the key and value types of the two maps and the AbstractionReturns newtype
//! are stand-ins. They shape only the callees, which are not compared here.
use serde::Serialize;

pub use seqmap::SeqMap;

pub mod open_orders {
    use super::*;

    pub type User = [u8; 20];

    #[derive(Serialize)]
    #[allow(non_snake_case)]
    pub struct PerpData {
        pub n: [u64; 2],
        pub s: [u64; 2],
        pub P: i64,
        pub p: u64,
        pub l: u64,
    }

    #[derive(Serialize)]
    pub struct UserData {
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub e: u64,
        #[serde(skip_serializing_if = "SeqMap::is_empty")]
        pub a: SeqMap<u64, PerpData>,
    }

    #[derive(Serialize)]
    pub struct OpenOrderTracker {
        pub user_to_data: SeqMap<User, UserData>,
    }
}
pub use open_orders::*;

pub mod clearinghouse {
    use super::*;
    use std::collections::BTreeSet;
    pub use seqmap::L1Map;

    #[derive(Serialize)]
    pub struct PerpUserState {
        pub u: u64,
        pub c: i64,
    }

    #[derive(Serialize, Default)]
    pub struct AbstractionReturns(pub BTreeSet<User>);

    #[derive(Serialize)]
    pub struct UserStates {
        pub user_to_state: SeqMap<User, PerpUserState>,
        pub users_with_positions: BTreeSet<User>,
        pub check_all_users_for_liquidatables: bool,
        pub asset_to_oi_szi: L1Map<u32, i64>,
        pub open_order_tracker: OpenOrderTracker,
        pub ar: AbstractionReturns,
    }

    #[derive(Serialize)]
    pub struct Clearinghouse {
        pub user_states: UserStates,
        pub n: u64,
    }
}
pub use clearinghouse::*;

#[inline(never)]
pub fn write_ch(v: &Clearinghouse) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

#[inline(never)]
pub fn write(v: &OpenOrderTracker) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
