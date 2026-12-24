//! RE-007 / 3916 probe (project-authored, MIT): pretty JSON writers of the clearinghouse
//! state, node 115 0x4482170 (Clearinghouse), 0x446b620 (UserStates), 0x3beac00 (PerpUserState) and 0x448b410
//! (CumFunding of a perp Position).
//!
//! Observed in node 115: the key strings, the field order each writer emits, every field
//! offset (Clearinghouse is 0x510 bytes, UserStates 0xe8), which fields go through a shared
//! serialize_entry and which through a per-field serialize_field, and the value shapes of
//! the fields the compared bodies touch (an i64 written in place for total_net_deposit, a
//! pointer for usdc_ntl_scale, whose writer emits a one-element sequence of an f64).
//! Inferred: type names and the types of fields whose writers are out-of-line calls.
//! Oracle, MainOrHip3 and DailyScaledVlms are layout stand-ins with the
//! observed sizes; they shape callees only, not the compared bodies. PerpMeta (node 115
//! 0x3c40400) is the decoded key set universe, pdi, marginTableIdToMarginTable, collateralToken,
//! collateralTokenName with the observed offsets; AssetMeta, MarginTable and MarginTier are
//! stand-ins whose writers stay out-of-line calls. MetaIdx and MetaCompanion are a harness
//! companion: a second u64 newtype in the meta unit keeps that unit's copy of serialize_u64
//! out of line, as the pdi field calls it in node 115. PerpData (node 115 0x4484470 and 0x517d8b0) is the
//! decoded key set n, s, P, p, l of the open-order tracker with the observed offsets and skips. PerpUserState (node 115
//! 0x3beac00 and 0x4d6fee0) is the decoded field set; VlmCompanionA and write_vca_compact are a
//! harness companion that keeps the u64 formatter out of line, as in node 115. OutcomeSpec
//! (node 115 0x4490790) is the decoded key set r, n, d, k with the observed field offsets;
//! TemplateRole and the L1Map element type are stand-ins whose writers stay out-of-line calls.
//! Leverage is a stand-in enum with a hand-written Serialize (as MainOrHip3): a derived enum
//! writer makes serialize_key inline everywhere. Position is the caller of the CumFunding
//! writer; its own body is not compared (it differs, see the packet README).
//! DeployerState (node 115 0x3c0ab30, 0x275af60 and 0x4d7b7d0) is the decoded key set at, ndo,
//! vnm, a, sd of the outcome deployer row (same fields as the MessagePack writer of
//! RE-010-i3919-outcome-deployer-serialize); the Rust field types are inferred from the offsets
//! and the callee kinds, the type names are guesses.
//! ChCompany is a harness companion: in node 115 the Clearinghouse writer shares its unit
//! with other bool, BTreeSet and i64 fields, which keeps those serialize_field calls inline.
use serde::Serialize;
use std::collections::BTreeSet;
pub use seqmap::{L1Map, SeqMap};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct User(pub [u8; 20]);
impl Serialize for User {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Perp(pub u64);
#[derive(Serialize, Clone, Copy, Default, PartialEq)]
pub struct Szi(pub i64);
#[derive(Serialize, Clone, Copy, Default, PartialEq)]
pub struct Ntl(pub u64);
#[derive(Serialize, Clone, Copy, Default, PartialEq)]
pub struct Sz(pub u64);
#[derive(Serialize, Clone, Copy, Default, PartialEq)]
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
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub n: [Ntl; 2],
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub s: [Sz; 2],
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub P: Szi,
        pub p: seqmap::Px,
        pub l: u32,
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
    pub type ScaledVlm = u64;
    #[derive(Serialize, Clone, Copy, Default, PartialEq)]
    pub struct RawVlm(pub u64);
    #[derive(Serialize, Clone, Copy, Default, PartialEq)]
    pub struct ScaledAndRawVlm {
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub s: ScaledVlm,
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub r: RawVlm,
    }
    #[derive(Serialize)]
    pub struct VlmCompanionA {
        pub a: ScaledVlm,
        pub b: ScaledVlm,
        pub c: bool,
    }
    #[derive(Serialize, Default, PartialEq)]
    pub struct PositionMap {
        #[serde(rename = "p", skip_serializing_if = "seqmap::is_default")]
        pub perp_to_position: L1Map<Perp, crate::position::Position>,
        #[serde(rename = "n", skip_serializing_if = "seqmap::is_default")]
        pub n_open_positions: usize,
    }
    #[derive(Serialize, PartialEq)]
    #[allow(non_snake_case)]
    pub struct PerpUserState {
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub u: Ntli,
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub p: PositionMap,
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub D: L1Map<chrono::NaiveDate, ScaledAndRawVlm>,
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub l: chrono::NaiveDateTime,
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub S: ScaledAndRawVlm,
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub r: ScaledVlm,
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
    #[serde(rename_all = "camelCase")]
    pub struct AssetMeta {
        pub name: String,
        pub sz_decimals: u32,
        pub max_leverage: u32,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct MarginTier {
        pub lower_bound: u64,
        pub max_leverage: u8,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct MarginTable {
        pub description: String,
        pub margin_tiers: Vec<MarginTier>,
    }
    #[derive(Clone, Copy, Serialize)]
    pub struct PerpDexIndex(pub u64);
    #[derive(Clone, Copy, Serialize)]
    pub struct MetaIdx(pub u64);
    #[derive(Serialize)]
    pub struct MetaCompanion { pub a: MetaIdx, pub b: MetaIdx }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct PerpMeta {
        pub universe: Vec<AssetMeta>,
        #[serde(rename = "pdi")]
        pub perp_dex_index: PerpDexIndex,
        pub margin_table_id_to_margin_table: L1Map<u64, MarginTable>,
        pub collateral_token: u64,
        pub collateral_token_name: String,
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

#[derive(Serialize, Clone, Copy, PartialEq)]
pub struct RawLeverage(pub std::num::NonZeroU32);
#[derive(Serialize, Clone, Copy, PartialEq)]
pub struct MarginTableId(pub std::num::NonZeroU32);
impl Default for MarginTableId {
    fn default() -> Self {
        MarginTableId(std::num::NonZeroU32::new(20).unwrap())
    }
}

pub mod funding {
    use super::*;
    /// Compared with node 115 0x448b410.
    #[derive(Serialize, Default, PartialEq)]
    pub struct CumFunding {
        #[serde(rename = "a", skip_serializing_if = "seqmap::is_default")]
        pub all_time: Ntli,
        #[serde(rename = "o", skip_serializing_if = "seqmap::is_default")]
        pub since_open: Ntli,
        #[serde(rename = "c", skip_serializing_if = "seqmap::is_default")]
        pub since_change: Ntli,
    }
}
pub mod leverage {
    use super::*;
    #[derive(PartialEq)]
    pub enum Leverage {
        Cross(RawLeverage),
        Isolated { leverage: RawLeverage, raw_usd: Ntli },
    }
    #[derive(Serialize)]
    struct IsolatedSer<'a> {
        l: &'a RawLeverage,
        u: &'a Ntli,
    }
    impl Default for Leverage {
        fn default() -> Self {
            Leverage::Cross(RawLeverage(std::num::NonZeroU32::new(20).unwrap()))
        }
    }
    impl Serialize for Leverage {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                Leverage::Cross(l) => l.serialize(s),
                Leverage::Isolated { leverage, raw_usd } => IsolatedSer { l: leverage, u: raw_usd }.serialize(s),
            }
        }
    }
}
pub mod position {
    use super::*;
    #[derive(Serialize, PartialEq)]
    #[allow(non_snake_case)]
    pub struct Position {
        #[serde(rename = "s", skip_serializing_if = "seqmap::is_default")]
        pub szi: Szi,
        #[serde(rename = "l", skip_serializing_if = "seqmap::is_default")]
        pub leverage: leverage::Leverage,
        #[serde(skip_serializing_if = "seqmap::is_default")]
        pub M: MarginTableId,
        #[serde(rename = "f", skip_serializing_if = "seqmap::is_default")]
        pub cum_funding: funding::CumFunding,
        #[serde(rename = "e", skip_serializing_if = "seqmap::is_default")]
        pub entry_ntl: Ntl,
    }
}
pub use position::Position;

#[inline(never)]
pub fn write_positions(v: &Vec<Position>) -> String {
    serde_json::to_string_pretty(v).unwrap()
}





#[inline(never)]
pub fn write_vca_compact(v: &VlmCompanionA) -> String {
    serde_json::to_string(v).unwrap()
}

pub mod outcome {
    use serde::Serialize;
    use seqmap::L1Map;
    #[derive(Serialize)]
    pub enum TemplateRole {
        StandaloneOutcome { side_names: Vec<String> },
        Question,
        QuestionOutcome { parent: u64 },
    }
    #[derive(Serialize)]
    pub struct OutcomeSpec {
        pub r: TemplateRole,
        pub n: String,
        pub d: String,
        pub k: L1Map<u64, [u64; 3]>,
    }
}

#[inline(never)]
pub fn write_outcomes(v: &L1Map<u64, outcome::OutcomeSpec>) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

pub mod deployer {
    use serde::Serialize;
    use seqmap::L1Map;
    use std::collections::BTreeSet;
    #[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    #[serde(rename_all = "camelCase")]
    pub enum OutcomeSubDeployerActionVariant {
        RegisterAndAssociateNamedOutcomeFromTemplate,
        RegisterQuestionFromTemplate,
        RegisterStandaloneOutcomeFromTemplate,
        SettleOutcome,
        SettleQuestion,
    }
    #[derive(Serialize, Clone, Copy)]
    pub struct Time(pub chrono::NaiveDateTime);
    #[derive(Serialize)]
    pub struct DeployerState {
        pub at: Time,
        pub ndo: u64,
        pub vnm: String,
        pub a: bool,
        pub sd: L1Map<OutcomeSubDeployerActionVariant, BTreeSet<crate::User>>,
    }
}

#[inline(never)]
pub fn write_deployers(v: &L1Map<crate::User, deployer::DeployerState>) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

pub mod reserve {
    //! RE-007 / 3916 probe (project-authored, MIT): node 115 0x420f0c0 is the derived
    //! ReserveAccumulator pretty JSON writer (keys spot, order_ntl, max_px, ema; ema at offset 0,
    //! spot 0x30, order_ntl 0x38, max_px 0x40). Observed there: spot is written in place through an
    //! out-of-line, argument-promoted serialize_u64 (writer, value), order_ntl and max_px through
    //! shared serialize_entry calls, ema through an out-of-line Serialize. Lots and UnitsCompanion
    //! are harness companions that give serialize_u64 and the EmaTracker writer a second caller
    //! (both have several callers in node 115). The names Units and Lots, the EmaTracker fields and
    //! the companion are stand-ins; the ReserveAccumulator field names are the target keys (the
    //! same as in RE-008-node115-reserve-accumulator-serialize).
    use serde::Serialize;
    #[derive(Serialize, Clone, Copy, PartialEq, Default)]
    pub struct Units(pub u64);
    #[derive(Serialize, Clone, Copy, PartialEq, Default)]
    pub struct Lots(pub u64);
    #[derive(Serialize)]
    pub struct EmaTracker { pub num: f64, pub denom: f64, pub d: u64, pub t: u64, pub n: u64, pub x: u64 }
    #[derive(Serialize)]
    pub struct ReserveAccumulator { pub spot: Units, pub order_ntl: u64, pub max_px: f64, pub ema: EmaTracker }
    #[derive(Serialize)]
    pub struct UnitsCompanion { pub a: Units, pub b: Lots, pub c: Lots, pub e: EmaTracker }
}

#[inline(never)]
pub fn write_reserves(v: &L1Map<u64, reserve::ReserveAccumulator>) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
#[inline(never)]
pub fn write_units_company(v: &reserve::UnitsCompanion) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

#[inline(never)]
pub fn write_reserve_vec(v: &Vec<reserve::ReserveAccumulator>) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

#[inline(never)]
pub fn write_meta_company(v: &meta::MetaCompanion) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

pub mod qids {
    //! Element writer of a pretty JSON u64 deque (node 115 0x3d53640 and 0x3d534c0, the
    //! collect_seq closure of serde_core, 382 bytes, the 382-byte siblings named in
    //! RE-001-node115-pretty-deque-ids). Observed: the element is one u64 written through an
    //! out-of-line, argument-promoted serialize_u64 (0x37be790 with the writer and the value).
    //! Qid, Qid2 and QHist are stand-ins: the element newtype and the deque owner are not
    //! established; Qid2 gives the unit's serialize_u64 copy a second caller.
    use serde::Serialize;
    use std::collections::VecDeque;
    #[derive(Serialize, Clone, Copy)]
    pub struct Qid(pub u64);
    #[derive(Serialize, Clone, Copy)]
    pub struct Qid2(pub u64);
    #[derive(Serialize)]
    pub struct QHist { pub sqp: VecDeque<Qid>, pub a: Qid2, pub b: Qid2 }
}
#[inline(never)]
pub fn write_qhist(v: &qids::QHist) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

pub mod prio_rate {
    //! The order-book priority rate newtype in its own module (own unit): node 115 0x4221260 is
    //! its out-of-line pretty writer, and the PriorityKey writer 0x4494d10 checks its result,
    //! which it can only do when the callee is outside its unit.
    use serde::Serialize;
    #[derive(Serialize, Clone, Copy)]
    pub struct PriorityRate(pub u32);
}
pub mod prio {
    //! Order-book priority key (node 115 0x4494d10, keys r then o; o at +0, r at +8), the field set
    //! of PriorityKey in RE-002-node115-trading-state-encoders. o is written in place through the
    //! argument-promoted serialize_u64 0x37be790; r through the out-of-line PriorityRate writer.
    //! Cloid2 and PrioCompanion are a harness companion: a second u64 newtype keeps the unit's
    //! serialize_u64 copy out of line, a second PriorityRate user keeps its writer out of line.
    use serde::Serialize;
    #[derive(Serialize, Clone, Copy)]
    pub struct Oid(pub u64);
    pub use crate::prio_rate::PriorityRate;
    #[derive(Serialize, Clone, Copy)]
    pub struct PriorityKey { pub r: PriorityRate, pub o: Oid }
    #[derive(Serialize, Clone, Copy)]
    pub struct Cloid2(pub u64);
    #[derive(Serialize)]
    pub struct PrioCompanion { pub a: Cloid2, pub b: PriorityRate, pub c: Cloid2 }
}
#[inline(never)]
pub fn write_prio(v: &Vec<prio::PriorityKey>) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
#[inline(never)]
pub fn write_prio_map(v: &L1Map<u64, prio::PriorityKey>) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
#[inline(never)]
pub fn write_prio_company(v: &prio::PrioCompanion) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

pub mod stk {
    //! Staking row (node 115 0x4222950, keys c, m, e; c at +0, m at +8, e at +0x10), the element of
    //! a sequence written by the staking writer 0x4223ef0 (through the entry 0x466aac0 and the
    //! collect_seq 0x4622c10). c and m go through one shared entry (0x46505b0, u64 written through
    //! the out-of-line itoa formatter), e in place through the argument-promoted serialize_u64
    //! 0x4504e20. Only the keys, offsets and callee kinds are observed: the names StakeRow and Epoch,
    //! the Px type of c and m, and the companion StkCompany (a second u64 newtype and a second
    //! StakeRow user) are stand-ins.
    use serde::Serialize;
    #[derive(Serialize, Clone, Copy)]
    pub struct Epoch(pub u64);
    #[derive(Serialize, Clone, Copy)]
    pub struct Epoch2(pub u64);
    #[derive(Serialize)]
    pub struct StakeRow { pub c: seqmap::Px, pub m: seqmap::Px, pub e: Epoch }
    #[derive(Serialize)]
    pub struct StkCompany { pub a: Epoch2, pub b: Epoch2, pub r: StakeRow }
}
#[inline(never)]
pub fn write_stake_rows(v: &Vec<stk::StakeRow>) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
#[inline(never)]
pub fn write_stk_company(v: &stk::StkCompany) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

pub mod obook {
    use serde::{Serialize, Serializer};
    use crate::L1Map;
    use seqmap::{SeqMap, Px};
    pub struct PKey(pub u64);
    pub struct Level(pub [u64; 16]);
    pub struct PKey2(pub u64);
    pub struct Level2(pub [u64; 16]);
    impl Serialize for PKey2 {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(std::hint::black_box(self).0 ^ 1) }
    }
    impl Serialize for Level2 {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(std::hint::black_box(self).0[1]) }
    }
    impl Serialize for PKey {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(std::hint::black_box(self).0) }
    }
    impl Serialize for Level {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(std::hint::black_box(self).0[0]) }
    }
    #[derive(Serialize)]
    pub struct Levels<K, V> { pub levels: L1Map<K, V> }
    #[derive(Serialize)]
    pub struct SideMap<T>(pub [T; 2]);
    #[derive(Serialize)]
    pub struct CloidTracker { pub user_trackers: SeqMap<crate::User, u64> }
    #[derive(Serialize)]
    pub enum Entry<T> {
        #[serde(rename = "v")]
        Vacant(usize),
        #[serde(rename = "o")]
        Occupied(T),
    }
    #[repr(C)]
    pub struct Order { lead: Option<u64>, rest: [u64; 32] }
    #[repr(C)]
    pub struct Order2 { lead: Option<u64>, rest: [u64; 32] }
    impl Serialize for Order2 {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let v = std::hint::black_box(self);
            let mut st = s.serialize_struct("Order2", 2)?;
            st.serialize_field("lead", &v.lead)?;
            st.serialize_field("word", &v.rest[2])?;
            st.end()
        }
    }
    impl Serialize for Order {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let v = std::hint::black_box(self);
            let mut st = s.serialize_struct("Order", 2)?;
            st.serialize_field("lead", &v.lead)?;
            st.serialize_field("word", &v.rest[1])?;
            st.end()
        }
    }
    #[derive(Serialize)]
    pub struct Slab<T> { pub e: Vec<Entry<T>>, pub l: usize, pub n: usize }
    #[derive(Serialize)]
    pub struct BookOrders<O>(pub Slab<O>);
    #[derive(Serialize, Clone, Copy)]
    pub struct Asset(pub u64);
    #[derive(Serialize)]
    pub struct Book<K, V, O, A, U> {
        pub halfs: [Levels<K, V>; 2],
        pub oid_to_key: SeqMap<u64, usize, std::hash::BuildHasherDefault<std::hash::DefaultHasher>>,
        pub cloid_tracker: CloidTracker,
        pub bod: BookOrders<O>,
        pub asset: A,
        pub user_states: L1Map<crate::User, U>,
        pub last_trade_px: Px,
        pub total_sz: u64,
    }
    #[derive(Serialize)]
    pub struct BookCompany { pub asset_b: Asset, pub px_b: Px, pub sz_b: u64, pub lv: Levels<PKey, Level>, pub hb: [Levels<PKey, Level>; 2], pub asset_c: crate::prio::Cloid2, pub hc: [Levels<PKey2, Level2>; 2] }
    pub type PerpBook = Book<PKey, Level, Order, Asset, u64>;
    pub type SpotBook = Book<PKey2, Level2, Order2, crate::prio::Cloid2, i64>;
    const _: () = assert!(std::mem::offset_of!(PerpBook, oid_to_key) == 0x00);
    const _: () = assert!(std::mem::offset_of!(PerpBook, cloid_tracker) == 0x38);
    const _: () = assert!(std::mem::offset_of!(PerpBook, bod) == 0x80);
    const _: () = assert!(std::mem::offset_of!(PerpBook, halfs) == 0xa8);
    const _: () = assert!(std::mem::offset_of!(PerpBook, user_states) == 0xe8);
    const _: () = assert!(std::mem::offset_of!(PerpBook, last_trade_px) == 0x108);
    const _: () = assert!(std::mem::offset_of!(PerpBook, asset) == 0x110);
    const _: () = assert!(std::mem::offset_of!(PerpBook, total_sz) == 0x118);
}
#[inline(never)]
pub fn write_book(v: &obook::PerpBook) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
#[inline(never)]
pub fn write_spot_book(v: &obook::SpotBook) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
#[inline(never)]
pub fn write_book_company(v: &obook::BookCompany) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

pub mod refo {
    //! Reference-oracle state pretty JSON writer (node 115 0x3670400, keys ktm +0, utl +0x20 (both L1Map-shaped: their entries inline an L1Map writer),
    //! roc +0x40, pxdg +0x78; pxdg skipped when the word at +0x90 is zero). ktm and utl go through
    //! out-of-line entries (0x46683d0, 0x4665020), roc and pxdg through an inline key and their
    //! out-of-line Serialize (0x4207c20, 0x3c6e510). Only the keys, offsets and callee kinds are
    //! observed: every field type here is a layout stand-in, and RefoCompany is a harness companion
    //! that gives the roc and pxdg Serialize impls a second caller.
    use serde::Serialize;
    use std::collections::BTreeMap;
    #[derive(Serialize)]
    pub struct KtmRow { pub a: u64, pub b: String, pub c: bool }
    #[derive(Serialize)]
    pub struct UtlRow { pub x: String, pub y: u64, pub z: Vec<u64> }
    #[derive(Serialize)]
    #[repr(C)]
    pub struct Roc { pub a: Vec<u64>, pub b: Vec<String>, pub c: u64 }
    #[derive(Serialize)]
    #[repr(C)]
    pub struct Pxdg { pub v: Vec<String>, pub n: u64 }
    impl Pxdg {
        pub fn is_empty(&self) -> bool { self.n == 0 }
    }
    #[derive(Serialize)]
    #[repr(C)]
    pub struct ReferenceOracle {
        pub ktm: seqmap::L1Map<u64, KtmRow>,
        pub utl: seqmap::L1Map<String, UtlRow>,
        pub roc: Roc,
        #[serde(skip_serializing_if = "Pxdg::is_empty")]
        pub pxdg: Pxdg,
    }
    #[derive(Serialize)]
    pub struct RefoCompany { pub r: Roc, pub p: Pxdg }
    const _: () = assert!(std::mem::offset_of!(ReferenceOracle, utl) == 0x20);
    const _: () = assert!(std::mem::offset_of!(ReferenceOracle, roc) == 0x40);
    const _: () = assert!(std::mem::offset_of!(ReferenceOracle, pxdg) == 0x78);
}
#[inline(never)]
pub fn write_refo(v: &refo::ReferenceOracle) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
#[inline(never)]
pub fn write_refo_company(v: &refo::RefoCompany) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

pub mod epochs {
    //! Staking epoch tracker pretty JSON writer (node 115 0x36c6290). Observed: keys and order
    //! epoch_states (+0, out-of-line entry 0x4648100 that inlines an L1Map writer), active_epoch
    //! (+0x58, u64 written in place by serialize_u64 0x43cdf40), cur_epoch_state (+0x20, the
    //! out-of-line EpochState writer 0x36c6dc0, also called from the epoch_states element writer),
    //! cur_epoch (+0x60, in place), epoch_duration_seconds (+0x50) and allowed_validators (+0x68)
    //! through out-of-line serialize_field calls 0x37ba820 and 0x37ba420. EpochState: keys
    //! validator_states (+0, entry 0x4661eb0) and start_time (+0x20, chrono collect_str 0x4592eb0).
    //! ValidatorState and the L1Map key types are stand-ins; EpochCount and EpochCompany are a harness
    //! companion (a second u64 newtype in the unit keeps serialize_u64 out of line).
    use crate::{L1Map, User};
    use serde::Serialize;
    use std::collections::BTreeSet;
    #[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Epoch(pub u64);
    #[derive(Serialize)]
    pub struct ValidatorState { pub stake: u64, pub jailed: bool }
    #[derive(Serialize)]
    pub struct EpochState {
        pub validator_states: L1Map<User, ValidatorState>,
        pub start_time: chrono::NaiveDateTime,
    }
    #[derive(Serialize)]
    pub struct EpochTracker {
        pub epoch_states: L1Map<Epoch, EpochState>,
        pub active_epoch: Epoch,
        pub cur_epoch_state: EpochState,
        pub cur_epoch: Epoch,
        pub epoch_duration_seconds: std::num::NonZeroU64,
        pub allowed_validators: BTreeSet<Validator>,
    }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Validator(pub [u8; 20]);
    impl Serialize for Validator {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
        }
    }
    #[derive(Serialize)]
    pub struct EpochCount(pub u64);
    #[derive(Serialize)]
    pub struct EpochCompany { pub a: EpochCount, pub b: EpochCount }
    const _: () = assert!(std::mem::offset_of!(EpochTracker, cur_epoch_state) == 0x20);
    const _: () = assert!(std::mem::offset_of!(EpochTracker, epoch_duration_seconds) == 0x50);
    const _: () = assert!(std::mem::offset_of!(EpochTracker, active_epoch) == 0x58);
    const _: () = assert!(std::mem::offset_of!(EpochTracker, cur_epoch) == 0x60);
    const _: () = assert!(std::mem::offset_of!(EpochTracker, allowed_validators) == 0x68);
}
#[inline(never)]
pub fn write_epochs(v: &epochs::EpochTracker) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
#[inline(never)]
pub fn write_epoch_company(v: &epochs::EpochCompany) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
pub mod nz_company {
    //! Harness companion: a second user of the NonZeroU64 serialize_entry, outside the epochs unit.
    #[derive(serde::Serialize)]
    pub struct NzCompany { pub d: std::num::NonZeroU64, pub e: bool }
}
#[inline(never)]
pub fn write_nz_company(v: &nz_company::NzCompany) -> String {
    serde_json::to_string_pretty(v).unwrap()
}

pub mod gpx {
    //! Pretty JSON writer of node 115 0x3bf00b0 (keys gpa, gpc, pgp, prp, mdb). Observed: offsets
    //! prp +0, pgp +0x40, gpa +0x88, gpc +0xa0, mdb +0xa8; gpa through the out-of-line entry 0x4663510
    //! (null when the first word is i64::MIN, else the out-of-line sequence writer 0x45fa980), gpc and
    //! prp through an inline key and their out-of-line writers 0x3bf0420 and 0x3bef4a0, pgp through the
    //! out-of-line entry 0x46626a0 (a User-keyed sequence), mdb through the shared u64 entry 0x46505b0.
    //! prp: keys d +0x20, D +0x28, r +0x30 (f64 entry 0x4643ed0), b +0 and A +0x10 (Option<f64> entry
    //! 0x46676a0), a +0x38 (bool entry 0x4649840). gpc: key gm (+0, u64 entry 0x4648c20). Type names,
    //! GpaRow and PgpRow are stand-ins; GpxCompany is a harness companion (second callers of the Gpc and
    //! Prp writers, the Mdb entry and the Vec<GpaRow> writer). mdb must be a plain newtype: a Px (niche)
    //! field is laid out before gpc.
    use crate::User;
    use seqmap::SeqMap;
    use serde::Serialize;
    #[derive(Serialize)]
    pub struct GpaRow { pub x: u64, pub y: String }
    #[derive(Serialize)]
    pub struct PgpRow { pub s: u64, pub t: bool }
    #[derive(Serialize)]
    pub struct Gpc { pub gm: u64 }
    #[derive(Serialize)]
    #[allow(non_snake_case)]
    pub struct Prp { pub d: f64, pub D: f64, pub r: f64, pub b: Option<f64>, pub a: bool, pub A: Option<f64> }
    #[derive(Serialize)]
    pub struct GpState {
        pub gpa: Option<Vec<GpaRow>>,
        pub gpc: Gpc,
        pub pgp: SeqMap<User, PgpRow>,
        pub prp: Prp,
        pub mdb: Mdb,
    }
    #[derive(Serialize)]
    pub struct Mdb(pub u64);
    #[derive(Serialize)]
    pub struct GpxCompany { pub c: Gpc, pub p: Prp, pub m: Mdb, pub g: Vec<GpaRow> }
    const _: () = assert!(std::mem::offset_of!(GpState, pgp) == 0x40);
    const _: () = assert!(std::mem::offset_of!(GpState, gpa) == 0x88);
    const _: () = assert!(std::mem::offset_of!(GpState, gpc) == 0xa0);
    const _: () = assert!(std::mem::offset_of!(GpState, mdb) == 0xa8);
    const _: () = assert!(std::mem::offset_of!(Prp, b) == 0 && std::mem::offset_of!(Prp, A) == 0x10);
    const _: () = assert!(std::mem::offset_of!(Prp, d) == 0x20 && std::mem::offset_of!(Prp, a) == 0x38);
}
#[inline(never)]
pub fn write_gpx(v: &gpx::GpState) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
#[inline(never)]
pub fn write_gpx_company(v: &gpx::GpxCompany) -> String {
    serde_json::to_string_pretty(v).unwrap()
}
