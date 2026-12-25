#![allow(dead_code)]
pub use base_l1map::L1Map;
use serde::{Serialize, Serializer};

pub mod exch {
    use indexmap::IndexMap;
    use serde::{Serialize, Serializer};
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Perp(pub usize);

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct NtlPriv(u64);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Ntl(pub NtlPriv);

#[derive(Serialize)]
pub struct Annotation {
    #[serde(rename = "l")]
    pub last_update_time: u64,
    #[serde(rename = "c")]
    pub category: String,
    #[serde(rename = "d")]
    pub description: String,
    #[serde(rename = "n")]
    pub display_name: Option<String>,
    #[serde(rename = "k")]
    pub keywords: Vec<String>,
}

pub struct SeqMap<K, V, S = std::hash::RandomState>(pub IndexMap<K, V, S>);
impl<K: Serialize, V: Serialize, S> Serialize for SeqMap<K, V, S> {
    fn serialize<Se: Serializer>(&self, s: Se) -> Result<Se::Ok, Se::Error> {
        s.collect_seq(&self.0)
    }
}

}

pub mod trackers {
    use super::exch::{self, Ntl, Perp};
    use super::L1Map;
    use serde::Serialize;
    use std::collections::BTreeSet;
#[derive(Serialize)]
pub struct FundingTracker {
    pub asset_to_premiums: L1Map<Perp, Vec<f64>>,
    pub override_impact_usd: exch::SeqMap<Perp, Ntl>,
    pub default_clamp: f64,
    pub default_impact_usd: Ntl,
    pub hl_only_perps: BTreeSet<Perp>,
    pub use_binance_formula: bool,
    pub perp_to_funding_multiplier: exch::SeqMap<Perp, f64>,
    pub perp_to_funding_interest_rate: exch::SeqMap<Perp, f64>,
    pub perp_to_funding_clamp: exch::SeqMap<Perp, f64>,
}

    /// Company only, not a #115 type. In #115 the bool field writer 0x2830440 has three callers in this
    /// codegen unit (0x274ff81 key length 25, 0x27522a0 key length 1, 0x276af4f). This struct gives the
    /// harness copy of that writer other callers with other keys, so it keeps its key arguments.
    #[derive(Serialize)]
    pub struct PerpDex {
        pub books: super::book::Books,
        pub funding_tracker: FundingTracker,
        pub twap_tracker: super::book::TwapTracker,
        #[serde(skip_serializing_if = "L1Map::is_empty")]
        pub perp_to_annotation: L1Map<Perp, exch::Annotation>,
    }

    #[derive(Serialize)]
    pub struct BoolCompany {
        pub a: exch::SeqMap<Perp, Ntl>,
        pub b: exch::SeqMap<Perp, f64>,
        pub c: L1Map<Perp, Vec<f64>>,
        pub d: BTreeSet<Perp>,
        pub perform_auto_deleveraging: bool,
        pub e: f64,
        pub f: Ntl,
        pub g: exch::SeqMap<Perp, f64>,
        pub h: bool,
    }
}
pub mod book {
    use super::L1Map;
    use serde::{Serialize, Serializer};

    /// Size stand-in for one order book (288 bytes); its own writer stays out of line.
    #[repr(C)]
    pub struct Book(pub [u64; 36]);
    impl Serialize for Book {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(&self.0[0].to_le_bytes())
        }
    }

    #[derive(Serialize)]
    pub struct Books(pub Vec<Book>);

    /// Size stand-in for a heap key, a user, a twap id and a twap row; out of line.
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct K16(pub [u64; 2]);
    impl Serialize for K16 {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(self.0[0])
        }
    }

    #[derive(Serialize)]
    pub struct TwapTracker {
        pub running_heap: std::collections::BinaryHeap<K16>,
        pub user_to_id_to_state: L1Map<K16, L1Map<K16, K16>>,
        pub user_to_id_to_waiting: L1Map<K16, L1Map<K16, K16>>,
    }
}

pub use book::*;
pub use exch::*;
pub use trackers::*;
