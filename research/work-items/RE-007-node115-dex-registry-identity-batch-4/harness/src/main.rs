#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, unexpected_cfgs)]
use chrono::NaiveDateTime;
use primitive_types::H160;
use serde::ser::{SerializeStruct, Serializer};
use serde::Serialize;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::num::NonZeroU64;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

mod assoc;
use assoc::*;
#[cfg(not(ss_main))]
mod settle;
#[cfg(not(ss_main))]
use settle::*;
#[cfg(ss_main)]
#[derive(Serialize, PartialEq, Default)]
pub enum SettleState { #[default] None, Some(Assoc<u64, String>, Assoc<u64, Vec<String>>) }
mod growth;
use growth::*;
#[derive(Clone, Copy)]
#[cfg_attr(not(newtype_call), derive(Serialize))]
pub struct Time(NaiveDateTime);
#[cfg(newtype_call)]
impl Serialize for Time {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { newtype(s, "Time", &self.0) }
}
#[derive(Clone, Copy)]
#[cfg_attr(not(newtype_call), derive(Serialize))]
pub struct OracleTimestamp(NaiveDateTime);
#[cfg(newtype_call)]
impl Serialize for OracleTimestamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { newtype(s, "OracleTimestamp", &self.0) }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(H160);
impl Serialize for Address {
    #[cfg(not(newtype_call))]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_newtype_struct("Address", &self.0) }
    #[cfg(newtype_call)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { newtype(s, "Address", &self.0) }
}
pub struct TransactionHash(H160);
impl Serialize for TransactionHash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { newtype(s, "TransactionHash", &self.0) }
}
/// Keeps the name a run-time argument, as in the captured helper signature.
#[inline(never)]
fn newtype<S: Serializer, T: Serialize>(s: S, name: &'static str, v: &T) -> Result<S::Ok, S::Error> { s.serialize_newtype_struct(name, v) }

#[derive(Serialize, Clone, Copy)]
pub enum DisabledState { Na, UserDisabled, ValidatorDisabled, #[serde(rename = "m")] M }

#[derive(Serialize)]
pub struct Hip3State {
    last_settlement_time: Time,
    deploy_time: Time,
    n_reserve_deployments_used: u64,
    disabled_state: DisabledState,
    m: bool,
}

pub struct Cap(u64);
/// The key is constant here when nothing else shares the helper.
#[cfg(cap_const)]
#[inline(never)]
fn cap_field<S: SerializeStruct>(st: &mut S, _key: &'static str, v: u64) -> Result<(), S::Error> { st.serialize_field("max_n_users_with_positions", &v) }
#[cfg(not(cap_const))]
#[inline(never)]
fn cap_field<S: SerializeStruct>(st: &mut S, key: &'static str, v: u64) -> Result<(), S::Error> { st.serialize_field(key, &v) }
pub struct Hip3Limits {
    total_oi_cap2: u64,
    oi_sz_cap_per_perp: u64,
    max_transfer_ntl2: u64,
    max_under_initial_margin_transfer_ntl2: u64,
    daily_px_range: NonZeroU64,
    max_n_users_with_positions: Cap,
}
impl Serialize for Hip3Limits {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Hip3Limits", 6)?;
        st.serialize_field("total_oi_cap2", &self.total_oi_cap2)?;
        st.serialize_field("oi_sz_cap_per_perp", &self.oi_sz_cap_per_perp)?;
        st.serialize_field("max_transfer_ntl2", &self.max_transfer_ntl2)?;
        st.serialize_field("max_under_initial_margin_transfer_ntl2", &self.max_under_initial_margin_transfer_ntl2)?;
        st.serialize_field("daily_px_range", &self.daily_px_range)?;
        cap_field(&mut st, "max_n_users_with_positions", self.max_n_users_with_positions.0)?;
        st.end()
    }
}

#[cfg(keyed)]
pub struct Cap2(u64);
#[cfg(keyed)]
impl Serialize for Cap2 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Cap2", 1)?;
        cap_field(&mut st, "other", self.0)?;
        st.end()
    }
}
#[derive(Serialize)]
pub struct Hip3Schema {
    name: String,
    full_name: String,
    deployer: Address,
    oracle_updater: Option<Address>,
    fee_recipient: Option<Address>,
    asset_to_oi_cap: Assoc<u64, u64>,
    sub_deployers: Assoc<u64, Assoc<H160, u8>>,
}

pub struct AssetSet(std::collections::BTreeSet<u64>);
impl Serialize for AssetSet {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(&self.0) }
}
#[derive(Serialize)]
pub struct Guard { a: u64, b: u64 }
#[derive(Serialize)]
pub struct Backstop { x: Vec<u64>, y: [u64; 3], n: u64, z: [u64; 2] }
impl Backstop { fn is_empty(&self) -> bool { self.n == 0 } }
#[derive(Serialize)]
pub struct DeployerFees { x: Vec<u8>, y: [u64; 3], n: u64, z: [u64; 2] }
impl DeployerFees { fn is_empty(&self) -> bool { self.n == 0 } }
/// Second user of helpers whose arguments the capture does not specialize.
#[derive(Serialize)]
pub enum Others { Secondary { a: f64, b: f64, c: Option<f64> }, Tertiary { d: f64, e: u64 } }
#[inline(never)]
fn grow(n: usize) {
    let mut a: Vec<u64> = vec![1; n];
    a.reserve(n * 3);
    a.extend(std::iter::repeat(7).take(n));
    core::hint::black_box(&a);
    let mut b: Vec<[u32; 3]> = vec![[1; 3]; n];
    b.extend_from_slice(&[[7; 3]; 2]);
    core::hint::black_box(&b);
}
fn is_default<T: Default + PartialEq>(t: &T) -> bool { *t == T::default() }

#[derive(Serialize)]
pub enum DexMetadata {
    Main {
        asset_to_recent_oi: Assoc<u64, i64>,
        override_max_oi_per_second: Assoc<u64, u64>,
        reset_recent_oi_bucket_guard: Guard,
        assets_at_open_interest_cap: AssetSet,
    },
    Hip3 {
        limits: Hip3Limits,
        schema: Box<Hip3Schema>,
        state: Hip3State,
        #[serde(skip_serializing_if = "Backstop::is_empty")]
        hip3_backstop_liquidator_state: Backstop,
        #[serde(skip_serializing_if = "is_default")]
        ss: SettleState,
        #[serde(skip_serializing_if = "DeployerFees::is_empty")]
        df: DeployerFees,
    },
}
#[derive(Serialize)]
pub struct Keys { p: Assoc<u64, i64>, q: Assoc<u64, u64>, v: Guard, w: bool, x: bool }

#[derive(Serialize)]
pub struct FeeScale { fs: f64, gm: GrowthMode }
#[derive(Serialize)]
pub struct GmUse { a: u64, gm: GrowthMode }
#[derive(Serialize)]
pub struct DeployerFeeState { df: FeeScale, lct: Option<Time> }

#[derive(Serialize)]
pub struct AdmissionSets {
    #[serde(rename = "as", skip_serializing_if = "is_default")]
    a: Assoc<H160, [u8; 2]>,
    #[serde(skip_serializing_if = "is_default")]
    mes: Assoc<u64, u64>,
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum StarAction { ModifyApproval, ModifyBackstopLiquidatorApproval, SetReduceOnly, Cancel, CancelAll, Order, SendAsset, SetOracle }
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Hip3DeployAction {
    RegisterAsset, SetOracle, InsertMarginTable, SetFeeRecipient, HaltTrading, SetMarginTableIds, SetOpenInterestCaps,
    SetFundingMultipliers, SetMarginModes, SetDeployerFees, SetFundingInterestRates, DisableDex, SetPerpAnnotation,
    MigrateDexQuoteToken, SetFundingClamps, Hip3Star(StarAction),
}

#[inline(never)]
fn pin<T: Serialize, S: Serializer>() {
    let f: fn(&T, S) -> Result<S::Ok, S::Error> = <T as Serialize>::serialize::<S>;
    core::hint::black_box(f);
}
/// Names the private writer type behind `rmp_serde::to_vec`.
struct Probe<T>(std::marker::PhantomData<T>);
impl<T: Serialize> Serialize for Probe<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { pin::<T, S>(); s.serialize_unit() }
}
#[inline(never)]
fn both<T: Serialize>() {
    #[cfg(not(no_fall))] { let _ = core::hint::black_box(rmp_serde::to_vec(&Probe::<T>(std::marker::PhantomData))); }
    #[cfg(all(not(no_fall), not(no_map)))] { let _ = core::hint::black_box(rmp_serde::to_vec_named(&Probe::<T>(std::marker::PhantomData))); }
    use rmp_serde::config::{DefaultConfig, StructMapConfig};
    #[cfg(not(no_vec))] { pin::<T, &mut rmp_serde::Serializer<Vec<u8>>>(); }
    #[cfg(all(not(no_vec), not(no_map)))] { pin::<T, &mut rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>>(); }
    #[cfg(not(no_mut))] { pin::<T, &mut rmp_serde::Serializer<&mut Vec<u8>>>(); }
    #[cfg(all(not(no_mut), not(no_map)))] { pin::<T, &mut rmp_serde::Serializer<&mut Vec<u8>, StructMapConfig<DefaultConfig>>>(); }
    #[cfg(not(no_pretty))] { pin::<T, &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'_>>>(); }
    #[cfg(not(no_json))] { pin::<T, &mut serde_json::Serializer<&mut Vec<u8>>>(); }
}
fn main() {
    if std::env::args().len() < 2 { return; }
    #[cfg(keyed)]
    both::<Cap2>();
    both::<OracleTimestamp>();
    both::<Address>();
    both::<Hip3State>();
    both::<Hip3Limits>();
    both::<Hip3Schema>();
    both::<DexMetadata>();
    #[cfg(others)]
    both::<Others>();
    #[cfg(any(others, grows))]
    grow(std::env::args().len());
    both::<Keys>();
    #[cfg(gm)]
    both::<GmUse>();
    #[cfg(fs)]
    both::<FeeScale>();
    #[cfg(newtype_call)]
    both::<TransactionHash>();
    both::<DeployerFeeState>();
    both::<AdmissionSets>();
    both::<Hip3DeployAction>();
}

/// The byte-matched serde source and the hand-written `dex-registry` encoders must emit the same bytes.
#[cfg(test)]
mod differential {
    use super::*;
    use dex_registry::disabled_record::{Date, Time as Time2, Timestamp};
    use dex_registry::schema as ours;
    use dex_registry::sub_deployers::{Hip3DeployAction as OurAction, SubDeployers};
    use dex_registry::disabled_state_codec::DisabledState as OurDisabled;

    const INTS: [u64; 12] = [0, 1, 127, 128, 255, 256, 65535, 65536, (1 << 32) - 1, 1 << 32, i64::MAX as u64, u64::MAX];

    fn agree<T: Serialize>(v: &T, encode: impl Fn(ours::WireMode, &mut Vec<u8>)) {
        for (mode, want) in [(ours::WireMode::Array, rmp_serde::to_vec(v)), (ours::WireMode::Map, rmp_serde::to_vec_named(v))] {
            let mut got = Vec::new();
            encode(mode, &mut got);
            assert_eq!(got, want.unwrap(), "{mode:?}");
        }
    }

    fn limits(i: usize) -> (Hip3Limits, ours::Hip3Limits) {
        let n = |k: usize| INTS[(i + k) % INTS.len()];
        let px = NonZeroU64::new(n(4)).unwrap_or(NonZeroU64::MIN);
        (Hip3Limits { total_oi_cap2: n(0), oi_sz_cap_per_perp: n(1), max_transfer_ntl2: n(2), max_under_initial_margin_transfer_ntl2: n(3),
                      daily_px_range: px, max_n_users_with_positions: Cap(n(5)) },
         ours::Hip3Limits { total_oi_cap2: n(0), oi_sz_cap_per_perp: n(1), max_transfer_ntl2: n(2), max_under_initial_margin_transfer_ntl2: n(3),
                            daily_px_range: px.get(), max_n_users_with_positions: n(5) })
    }

    #[test]
    fn limits_agree() {
        for i in 0..INTS.len() {
            let (a, b) = limits(i);
            agree(&a, |m, o| b.encode_msgpack(m, o));
        }
    }

    #[test]
    fn schema_agrees() {
        let h = |b: u8| std::array::from_fn::<u8, 20, _>(|i| b.wrapping_mul(i as u8 + 1));
        for (i, len) in [0usize, 1, 31, 32, 255, 256, 65535, 65536].into_iter().enumerate() {
            let (name, full_name) = ("n".repeat(len), "f".repeat(65536 - len));
            let updater = (i % 2 == 0).then(|| h(0xfe));
            let fee = (i % 3 == 0).then(|| h(0x10));
            // Array headers change width at 16 and 65536 entries.
            let caps: BTreeMap<u64, u64> = (0..[0, 1, 15, 16, 17, 300, 65535, 65536][i]).map(|k: u64| (k * k, INTS[k as usize % 12])).collect();
            let a = Hip3Schema {
                name: name.clone(), full_name: full_name.clone(), deployer: Address(H160(h(7))),
                oracle_updater: updater.map(|x| Address(H160(x))), fee_recipient: fee.map(|x| Address(H160(x))),
                asset_to_oi_cap: if i % 2 == 0 { Assoc::Tree(caps.clone()) } else { Assoc::Ring(caps.iter().map(|(k, v)| (*k, *v)).collect()) },
                sub_deployers: Assoc::default(),
            };
            let b = ours::Hip3Schema { name, full_name, deployer: h(7), oracle_updater: updater, fee_recipient: fee, asset_to_oi_cap: caps,
                                       sub_deployers: SubDeployers::default() };
            agree(&a, |m, o| b.encode_msgpack(m, o));
        }
    }

    #[test]
    fn state_agrees() {
        let disabled = [(DisabledState::Na, OurDisabled::Na), (DisabledState::UserDisabled, OurDisabled::UserDisabled),
                        (DisabledState::ValidatorDisabled, OurDisabled::ValidatorDisabled), (DisabledState::M, OurDisabled::M)];
        for (i, n) in INTS.into_iter().enumerate() {
            let (d, o) = disabled[i % 4];
            // Leap day, each fraction width, years outside 0..=9999 and a leap second (nanos >= 1e9).
            let (y, ord, secs, nanos) = [(2024, 60, 86399, 0), (1970, 1, 0, 1_000_000), (2025, 365, 3723, 4_000), (9999, 365, 86399, 999_999_999),
                (-1, 1, 0, 0), (10000, 1, 1, 0), (2016, 366, 86399, 1_500_000_000)][i % 7];
            let time = chrono::NaiveDate::from_yo_opt(y, ord).unwrap()
                .and_time(chrono::NaiveTime::from_num_seconds_from_midnight_opt(secs, nanos).unwrap());
            let ts = Timestamp { date: Date::new(y, ord as u16).unwrap(), time: Time2::new(secs, nanos).unwrap() };
            let a = Hip3State { last_settlement_time: Time(time), deploy_time: Time(time), n_reserve_deployments_used: n, disabled_state: d, m: i % 2 == 1 };
            let b = ours::Hip3State { last_settlement_time: ts, deploy_time: ts, n_reserve_deployments_used: n, disabled_state: o, m: i % 2 == 1 };
            agree(&a, |m, o| b.encode_msgpack(m, o));
        }
    }

    #[test]
    fn deploy_actions_agree() {
        use Hip3DeployAction as A;
        use StarAction as S;
        let all = [A::Hip3Star(S::ModifyApproval), A::Hip3Star(S::ModifyBackstopLiquidatorApproval), A::Hip3Star(S::SetReduceOnly),
            A::Hip3Star(S::Cancel), A::Hip3Star(S::CancelAll), A::Hip3Star(S::Order), A::Hip3Star(S::SendAsset), A::Hip3Star(S::SetOracle),
            A::RegisterAsset, A::SetOracle, A::InsertMarginTable, A::SetFeeRecipient, A::HaltTrading, A::SetMarginTableIds, A::SetOpenInterestCaps,
            A::SetFundingMultipliers, A::SetMarginModes, A::SetDeployerFees, A::SetFundingInterestRates, A::DisableDex, A::SetPerpAnnotation,
            A::MigrateDexQuoteToken, A::SetFundingClamps];
        assert_eq!(all.len(), OurAction::ALL.len());
        for (a, b) in all.iter().zip(OurAction::ALL) { agree(a, |_, o| b.encode_msgpack(o)); }
    }
}
