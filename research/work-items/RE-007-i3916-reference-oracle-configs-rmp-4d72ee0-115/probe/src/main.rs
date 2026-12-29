#![forbid(unsafe_code)]
#![allow(dead_code, unexpected_cfgs)]
use chrono::NaiveDateTime;
use primitive_types::H160;
use serde::ser::{SerializeStruct, Serializer};
use serde::Serialize;
use std::num::NonZeroU64;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

mod assoc;
use assoc::*;
#[derive(Serialize, PartialEq, Default)]
pub enum SettleState { #[default] None, Some(Assoc<u64, String>, Assoc<u64, Vec<String>>) }
mod unk;
mod growth;
use growth::*;
#[derive(Clone, Copy)]
#[derive(Serialize)]
pub struct Time(NaiveDateTime);
#[derive(Clone, Copy)]
#[derive(Serialize)]
pub struct OracleTimestamp(NaiveDateTime);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(H160);
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_newtype_struct("Address", &self.0) }
}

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

pub struct Cap2(u64);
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
pub struct DeployerFeeState { df: FeeScale, lct: Option<Time> }

fn eq_false(b: &bool) -> bool { *b == false }
fn late_off(b: &bool) -> bool { if *b { false } else { true } }
fn cmp_default<T: Default + PartialOrd>(b: &T) -> bool { b.partial_cmp(&T::default()) == Some(std::cmp::Ordering::Equal) }
/// Other users of the bool field helper: one-letter keys everywhere, and a 16-byte key through to_vec only.
#[derive(Serialize)]
pub struct Flags {
    a: u64,
    b: f64,
    #[serde(skip_serializing_if = "is_default")]
    e: bool,
    f: bool,
    #[serde(skip_serializing_if = "is_default")]
    g: bool,
    h: bool,
    i: bool,
}
#[derive(Serialize)]
pub struct Switches {
    abc: u64,
    def: f64,
    ghi: Option<Time>,
    sixteen_byte_key: bool,
    #[serde(skip_serializing_if = "is_default")]
    sixteen_byte_kez: bool,
    sixteen_byte_kex: bool,
    sixteen_byte_kew: bool,
}
fn off(b: &bool) -> bool { !*b }
#[derive(Serialize, Clone, Copy, PartialEq, Default)]
pub struct Hip3ApprovedUserState {
    #[serde(skip_serializing_if = "off")]
    r: bool,
    #[serde(skip_serializing_if = "off")]
    b: bool,
}
#[derive(Serialize)]
pub struct Hip3StarState {
    #[serde(rename = "as", skip_serializing_if = "is_default")]
    a: Assoc<H160, Option<Hip3ApprovedUserState>>,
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

#[derive(Serialize, Clone, Copy)]
pub enum LiquidatorMode { #[serde(rename = "e")] E, #[serde(rename = "x")] X, #[serde(rename = "d")] D }
#[derive(Serialize)]
pub struct Hip3BackstopLiquidatorParams { m: LiquidatorMode, half_life: Option<f64>, max_slippage: f64, max_n_depositors: usize }
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum DecayMode { E, A, D }
#[derive(Serialize)]
pub struct KeyDecay {
    m: DecayMode,
    n: u64,
    r: f64,
    #[serde(skip_serializing_if = "is_default")]
    k: bool,
    #[serde(skip_serializing_if = "is_default")]
    c: bool,
}
#[derive(Serialize)]
pub struct PerpDexKeyTracker { d: KeyDecay, kto: Assoc<u64, u64> }
#[derive(Serialize)]
pub struct ConfigsWithChanges { d: ReferenceOracleConfig, kto: KtoMap }
#[derive(Serialize)]
pub struct ReferenceOracleConfig {
    m: DecayMode,
    n: u64,
    r: f64,
    #[serde(skip_serializing_if = "is_default")]
    k: bool,
    #[serde(skip_serializing_if = "is_default")]
    c: bool,
}
pub struct KtoMap(Assoc<[u64; 2], ReferenceOracleConfigChange>);
impl Serialize for KtoMap {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { let mut it = Some(self.0.iter()); s.collect_seq(it.take().unwrap()) }
}
#[derive(Serialize)]
pub struct ReferenceOracleConfigChange {
    m: Option<DecayMode>,
    n: Option<u64>,
    r: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    k: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    c: Option<bool>,
}
/// Company record: bool fields that are always written, after six other fields. In #115 the field writer for `bool`
/// over an owned `Vec` (0x4e0d420) has callers that pass a variable value (the Vault writer 0x4d7e5d0), so it takes
/// the value as an argument. Every other caller in this probe skips a false value and so passes `true`, which the
/// compiler would fold into the writer. A build device, not a claim about a node type.
#[cfg(not(no_company))]
#[derive(Serialize)]
pub struct BoolCompany { b: u64, e: u64, f: u64, g: u64, h: u64, i: u64, open: bool, closed: bool }
#[derive(Serialize)]
pub struct ConfigChangeTwin {
    m: Option<DecayMode>,
    n: Option<u64>,
    r: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    k: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    w: Option<bool>,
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
    use rmp_serde::config::{DefaultConfig, StructMapConfig};
    #[cfg(any(pa, not(split)))]
    let _ = core::hint::black_box(rmp_serde::to_vec(&Probe::<T>(std::marker::PhantomData)));
    #[cfg(any(pb, not(split)))]
    let _ = core::hint::black_box(rmp_serde::to_vec_named(&Probe::<T>(std::marker::PhantomData)));
    #[cfg(any(pc, not(split)))]
    pin::<T, &mut rmp_serde::Serializer<Vec<u8>>>();
    #[cfg(any(pd, not(split)))]
    pin::<T, &mut rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>>();
    #[cfg(any(pe, not(split)))]
    pin::<T, &mut rmp_serde::Serializer<&mut Vec<u8>>>();
    #[cfg(any(pf, not(split)))]
    pin::<T, &mut rmp_serde::Serializer<&mut Vec<u8>, StructMapConfig<DefaultConfig>>>();
    #[cfg(any(pg, not(split)))]
    pin::<T, &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'_>>>();
    #[cfg(any(ph, not(split)))]
    pin::<T, &mut serde_json::Serializer<&mut Vec<u8>>>();
}
fn main() {
    if std::env::args().len() < 2 { return; }
    both::<Hip3BackstopLiquidatorParams>();
    both::<PerpDexKeyTracker>();
    both::<ConfigsWithChanges>();
    #[cfg(not(no_company))]
    both::<BoolCompany>();
    #[cfg(not(no_twin))]
    both::<ConfigChangeTwin>();
    both::<Flags>();
    let _ = core::hint::black_box(rmp_serde::to_vec(&Probe::<Switches>(std::marker::PhantomData)));
    both::<Cap2>();
    both::<OracleTimestamp>();
    both::<Address>();
    both::<Hip3State>();
    both::<Hip3Limits>();
    both::<Hip3Schema>();
    both::<DexMetadata>();
    #[cfg(any(others, early))]
    both::<Others>();
    #[cfg(any(others, early))]
    grow(std::env::args().len());
    both::<Keys>();
    both::<DeployerFeeState>();
    both::<Hip3StarState>();
    both::<Hip3DeployAction>();
    both::<unk::Unsized>();
    both::<Buckets<u64, u64>>();
}

