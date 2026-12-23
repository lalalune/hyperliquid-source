//! RE-007 / 3916 probe (project-authored, MIT): pretty JSON writers of the clearinghouse
//! state, node 115 0x4482170 (Clearinghouse) and 0x446b620 (UserStates).
//!
//! Observed in node 115: the key strings, the field order each writer emits, every field
//! offset (Clearinghouse is 0x510 bytes, UserStates 0xe8), which fields go through a shared
//! serialize_entry and which through a per-field serialize_field, and the value shapes of
//! the fields the compared bodies touch (an i64 written in place for total_net_deposit, a
//! pointer for usdc_ntl_scale, whose writer emits a one-element sequence of an f64).
//! Inferred: type names and the types of fields whose writers are out-of-line calls.
//! PerpMeta, Oracle, MainOrHip3, DailyScaledVlms, PerpUserState and PerpData are layout
//! stand-ins with the observed sizes; they shape callees only, not the compared bodies.
//! ChCompany is a harness companion: in node 115 the Clearinghouse writer shares its unit
//! with other bool, BTreeSet and i64 fields, which keeps those serialize_field calls inline.
use serde::Serialize;
use std::collections::BTreeSet;
pub use seqmap::{L1Map, SeqMap};

pub type User = [u8; 20];
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Perp(pub u64);
#[derive(Serialize, Clone, Copy)]
pub struct Szi(pub i64);
#[derive(Serialize, Clone, Copy)]
pub struct Ntl(pub u64);
#[derive(Serialize, Clone, Copy)]
#[serde(transparent)]
pub struct Ntli(pub i64);
pub type UsdcNtl = Ntl;
#[derive(Serialize, Clone, Copy)]
pub struct UsdcNtlScaleSerde(pub [f64; 1]);
#[derive(Serialize, Clone, Copy)]
pub struct MaxLeverage(pub std::num::NonZeroU8);
#[derive(Serialize, Clone, Copy)]
pub struct Time {
    pub d: i32,
    pub s: u32,
    pub f: u32,
}

pub mod open_orders {
    use super::*;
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
        #[serde(rename = "u")]
        pub user_to_data: SeqMap<User, UserData>,
    }
}
pub use open_orders::*;

pub mod trackers {
    use super::*;
    #[derive(Serialize)]
    #[allow(non_snake_case)]
    pub struct PerpUserState {
        pub u: i64,
        pub p: L1Map<Perp, Szi>,
        pub l: Option<u64>,
        pub D: Vec<u64>,
    }

    #[derive(Serialize)]
    pub struct AbstractionReturns(pub BTreeSet<User>);

    /// Compared with node 115 0x446b620.
    #[derive(Serialize)]
    pub struct UserStates {
        pub user_to_state: SeqMap<User, PerpUserState>,
        pub users_with_positions: BTreeSet<User>,
        pub check_all_users_for_liquidatables: bool,
        pub asset_to_oi_szi: L1Map<Perp, Szi>,
        pub open_order_tracker: OpenOrderTracker,
        pub ar: AbstractionReturns,
    }
}
pub use trackers::*;

pub mod meta {
    use super::*;
    #[derive(Serialize)]
    pub struct PerpMeta {
        pub universe: Vec<u64>,
        pub margin_tables: [u64; 9],
    }
}
pub mod oracle {
    use super::*;
    #[derive(Serialize)]
    pub struct Oracle {
        pub pxs: Vec<u64>,
        pub rest: [[u64; 17]; 3],
    }
}
pub mod hip3 {
    use super::*;
    #[derive(Serialize)]
    pub struct MainData {
        pub a: Vec<u64>,
        pub b: [[u64; 7]; 5],
    }
    #[derive(Serialize)]
    pub struct Hip3Data {
        pub c: Vec<u64>,
        pub d: u64,
    }
    pub enum MainOrHip3 {
        Main(MainData),
        Hip3(Hip3Data),
    }
    impl Serialize for MainOrHip3 {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                MainOrHip3::Main(m) => m.serialize(s),
                MainOrHip3::Hip3(h) => h.serialize(s),
            }
        }
    }
}
pub mod vlm {
    use super::*;
    #[derive(Serialize)]
    pub struct DailyScaledVlms(pub std::collections::VecDeque<[u64; 3]>);
}

pub mod clearinghouse {
    use super::*;
    /// Compared with node 115 0x4482170.
    #[derive(Serialize)]
    pub struct Clearinghouse {
        pub meta: meta::PerpMeta,
        pub user_states: UserStates,
        pub oracle: oracle::Oracle,
        pub total_net_deposit: Ntli,
        pub total_non_bridge_deposit: Ntl,
        pub perform_auto_deleveraging: bool,
        pub adl_shortfall_remaining: Ntl,
        pub bridge2_withdraw_fee: UsdcNtl,
        pub daily_exchange_scaled_and_raw_vlms: vlm::DailyScaledVlms,
        pub halted_assets: BTreeSet<Perp>,
        pub override_max_signed_distances_from_oracle: L1Map<Perp, f64>,
        pub max_withdraw_leverage: MaxLeverage,
        pub last_set_global_time: Time,
        pub lnsgt: Time,
        pub usdc_ntl_scale: UsdcNtlScaleSerde,
        pub isolated_external: L1Map<Perp, f64>,
        pub isolated_oracle: L1Map<Perp, f64>,
        pub moh: hip3::MainOrHip3,
        pub znfn: Ntl,
    }

    /// Harness companion (see the crate comment).
    #[derive(Serialize)]
    pub struct ChCompany {
        pub a: bool,
        pub b: BTreeSet<Perp>,
        pub c: Ntli,
        pub d: i64,
        pub e: Szi,
        pub f: Vec<i64>,
    }
}
pub use clearinghouse::{ChCompany, Clearinghouse};

#[inline(never)]
pub fn write(v: &Clearinghouse) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

#[inline(never)]
pub fn write_company(v: &ChCompany) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
