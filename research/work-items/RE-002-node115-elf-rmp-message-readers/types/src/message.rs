//! More structs, found from their MessagePack readers. A module states the address of that
//! reader, the first one for structs with type parameters. Fields typed `Quantity`, `Map` and
//! `List` state the reader that #115 calls for them.
use crate::stand_ins::*;
use serde::Deserialize;
use std::{collections::BTreeSet, num::*};

#[derive(Deserialize, Default)]
pub struct Hip3Deployer(pub Hash<20>);
#[derive(Deserialize, Default)]
pub struct Perp(pub usize);
#[derive(Deserialize, Default)]
pub struct ReserveIndex(pub u64);
#[derive(Deserialize, Default)]
pub struct Spot(pub usize);
#[derive(Deserialize, Default)]
pub struct Unvalidated<T>(pub T);
pub fn one32() -> NonZeroU32 { NonZeroU32::MIN }
pub fn one8() -> NonZeroU8 { NonZeroU8::MIN }

pub mod at_17deff0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Slab<P0> {
        pub e: P0,
        pub l: usize,
        pub n: usize,
    }
}
pub mod at_18c4df0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TwapTrigger<P0> {
        pub p: P0,
        #[serde(default)] pub a: bool,
    }
}
pub mod at_18cd4f0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct WaitingTwap<P1, P2> {
        pub u: Hash<20>,
        pub t: P1,
        pub s: P2,
        pub T: u64,
    }
}
pub mod at_18cee20 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct MedianStreamTracker<P0, P1, P2> {
        pub v: P0,
        pub b: P1,
        #[serde(default)] pub m: P2,
    }
}
pub mod at_18ddae0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Half<P0> {
        pub levels: P0,
    }
}
pub mod at_18e1ea0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct FirewallEntry {
        pub allowed: bool,
        pub name: String,
    }
}
pub mod at_1909810 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TwapTracker<P1, P2> {
        pub running_heap: List<Vec<[u8; 40]>, 0x1b24fb0>,
        pub user_to_id_to_state: P1,
        #[serde(default)] pub user_to_id_to_waiting: P2,
    }
}
pub mod at_1949fc0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct UserState {
        #[serde(alias = "ownership")] pub o: at_1c46fa0::Ownership,
        #[serde(alias = "net_ledger_change")] pub n: Quantity<Ntli, 0x17cb550>,
        #[serde(alias = "vault_entry_time")] pub v: NestedTime,
        #[serde(alias = "last_deposit_time")] pub l: NestedTime,
    }
}
pub mod at_1959690 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct StakeDiscountTiers {
        pub tiers: List<Vec<[u8; 16]>, 0x1aa3c30>,
    }
}
pub mod at_196e3a0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TwapState<P1, P4, P5> {
        pub u: Hash<20>,
        pub s: P1,
        pub t: u64,
        pub n: NestedTime,
        pub e: P4,
        pub E: P5,
        pub S: u64,
    }
}
pub mod at_19a83c0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct LevelSummary<P0> {
        pub s: P0,
        pub n: usize,
    }
}
pub mod at_1a02170 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct OraclePx {
        #[serde(default, alias = "last_update_time")] pub u: Time,
        #[serde(alias = "px")] pub p: Quantity<Px, 0x17f3ed0>,
        #[serde(alias = "daily_px")] pub d: Quantity<Px, 0x17f3ed0>,
    }
}
pub mod at_1a140a0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ReserveLegState {
        #[serde(default, alias = "total_share")] pub t: Quantity<Wei, 0x17e0a70>,
        #[serde(default, alias = "mint_cap")] pub m: Quantity<Wei, 0x17e0a70>,
        #[serde(default)] pub u: Quantity<Wei, 0x17e0a70>,
        #[serde(alias = "index")] pub i: ReserveIndex,
    }
}
pub mod at_1a17fb0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct EvmTxLookup {
        pub blockNumber: u64,
        pub index: u64,
    }
}
pub mod at_1a255a0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TwapSchedule<P2, P3, P4, P6> {
        #[serde(default)] pub r: bool,
        #[serde(default)] pub R: bool,
        pub a: P2,
        pub s: P3,
        pub z: P4,
        pub d: Duration,
        #[serde(default)] pub sp: P6,
    }
}
pub mod at_1a7a660 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct RawMarginTable {
        pub description: String,
        pub marginTiers: List<Vec<[u8; 16]>, 0x1b84280>,
    }
}
pub mod at_1af49d0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Hip3Schema {
        pub name: String,
        pub full_name: Hip3Deployer,
        pub deployer: Hip3Deployer,
        #[serde(default)] pub oracle_updater: Option<Hash<20>>,
        #[serde(default, alias = "override_fee_recipient")] pub fee_recipient: Option<Hash<20>>,
        #[serde(default)] pub asset_to_oi_cap: Map<TreeMap<[u8; 16]>, 0x1a1b680>,
        #[serde(default)] pub sub_deployers: Map<TreeMap<[u8; 32]>, 0x1b56d40>,
    }
}
pub mod at_1b18ec0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct EthEventId {
        #[serde(alias = "block_number")] pub b: u64,
        #[serde(alias = "tx_index")] pub t: u64,
        #[serde(alias = "event_type")] pub e: u64,
        #[serde(alias = "event_index")] pub i: u64,
        #[serde(alias = "tx_hash")] pub h: Hash<20>,
    }
}
pub mod at_1b28c80 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Level<P5> {
        #[serde(default)] pub f: usize,
        #[serde(default)] pub l: usize,
        #[serde(default)] pub p: Map<TreeMap<[u8; 24]>, 0x1c04820>,
        #[serde(default)] pub q: List<Vec<[u8; 32]>, 0x19685b0>,
        #[serde(default)] pub z: usize,
        pub s: P5,
    }
}
pub mod at_1b62250 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct OracleSnapshot {
        pub pxs2: List<Vec<[u8; 96]>, 0x19bc3a0>,
    }
}
pub mod at_1bba6d0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Range {
        pub order_sz: Quantity<Sz, 0x17c97f0>,
        pub points: List<Vec<[u8; 24]>, 0x1a268d0>,
    }
}
pub mod at_1bdd100 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ActionDelayer {
        pub delayed_actions: Map<TreeMap<[u8; 32]>, 0x18f38a0>,
        pub user_to_n_delayed_actions: Map<TreeMap<[u8; 40]>, 0x19bbb80>,
        #[serde(default)] pub ldb: Map<TreeMap<[u8; 32]>, 0x19b9fe0>,
        pub n_total_delayed_actions: usize,
        pub max_n_delayed_actions: usize,
        #[serde(default)] pub delay_scale: f64,
    }
}
pub mod at_1c46fa0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Ownership {
        #[serde(alias = "fraction")] pub f: f64,
        #[serde(alias = "basis")] pub b: Quantity<Ntl, 0x17d4770>,
    }
}
pub mod at_1a001c0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct FeeTiers {
        pub vip: List<Vec<[u8; 48]>, 0x1989180>,
        pub mm: List<Vec<[u8; 16]>, 0x1b97bb0>,
    }
}
pub mod at_195f500 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct MultiSigSigners {
        #[serde(alias = "au", alias = "authorized_users")] pub authorizedUsers: List<BTreeSet<u64>, 0x1a391d0>,
        pub threshold: usize,
    }
}
pub mod at_19cd8d0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct MultiSigTracker {
        pub user_to_multi_sig_signers: Map<InlineMap<Dropped<55>>, 0x1bce9e0>,
    }
}
pub mod at_1ab4fb0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ValueState<P0, P1> {
        pub vks: P0,
        pub hvs: P1,
    }
}
