//! Delayed actions, the market maker vault, exchange settings and the voted fee schedule.
use super::*;
use exch::{FeeRateMap, Spot};
use spot_evm::AlloyB256;
use std::collections::BTreeSet;
use std::num::NonZeroU64;

/// Midnight of 1971-01-01, the start value of every bucket guard.
static FIRST_YEAR: Time = Time(InnerTime(DateTime { date: std::num::NonZeroI32::new(0xf6601b).unwrap(), secs: 0, nanos: 0 }));
impl Time {
    /// Milliseconds since 1970; earlier times count as zero.
    #[inline(never)]
    pub fn unix_millis(&self) -> u64 {
        let DateTime { date, secs, nanos } = self.0 .0;
        let year = (date.get() >> 13) as i64;
        let days = year * 1461 / 4 - year / 100 + year / 400 + ((date.get() >> 4) & 0x1ff) as i64;
        u64::try_from(std::hint::black_box((days * 86_400 + secs as i64) * 1_000 + (nanos / 1_000_000) as i64)).unwrap()
    }
}
fn every_three_seconds() -> BucketGuard { BucketGuard::new(NonZeroU64::new(3_000).unwrap()) }
impl BucketGuard {
    pub fn new(bucket_millis: NonZeroU64) -> Self { BucketGuard(bucket::BucketGuard { last_bucket: FIRST_YEAR.unix_millis() / bucket_millis, bucket_millis }) }
}

#[derive(De, Clone, Copy)] #[serde(rename_all = "lowercase")] pub enum UtaKind { Technical, Treasury }
#[derive(De)] pub struct PublisherVisorVersionReport { pub version: Option<H160>, pub time: Time }
#[derive(De)] pub struct ExchangeMisc {
    pub uta: L1Map<User, (usize, UtaKind)>, pub mou: oracle_hip3::OracleUpdates, #[serde(default)] pub sgd: Option<f64>,
    #[serde(default = "every_three_seconds")] pub sog: BucketGuard, #[serde(default)] pub tde: bool, #[serde(default = "yes")] pub tce: bool,
    #[serde(default)] pub i: Option<(u64, bool)>, #[serde(default = "thousand")] pub mtpt: usize, #[serde(default)] pub pmc: Time,
    #[serde(default)] pub sre: BTreeSet<User>, #[serde(default)] pub vpv: L1Map<CValidator, PublisherVisorVersionReport>, #[serde(default = "thousand_nz")] pub aci: NonZeroU64,
}
fn unit_scale() -> f64 { 1.0 }
fn yes() -> bool { true }
fn thousand() -> usize { 1_000 }
fn thousand_nz() -> NonZeroU64 { NonZeroU64::new(1_000).unwrap() }

/// Resting order size and price range of one spot pair.
#[derive(De)] pub struct Point { pub o: Option<Oid>, #[serde(rename = "p")] pub px: spot_qty::Px }
#[derive(De)] pub struct Range { pub order_sz: spot_qty::Sz, pub points: Vec<Point> }
#[derive(De)] pub struct Hyperliquidity { pub spot_to_range: L1Map<Spot, Option<Range>>, #[serde(default = "every_three_seconds")] pub ensure_order_bucket_guard: BucketGuard }

/// Work that keeps the stand-in reader above the inline threshold, as the real reader of 226 variants is.
macro_rules! bulk { ($v:ident $($n:literal)*) => { $(std::hint::black_box($v ^ $n);)* } }
/// Stand-in for the action enum: 226 variants of 240 bytes with an out-of-line reader and drop.
macro_rules! action { ($($v:ident)*) => { pub enum Action { $($v([u64; 29]),)* } } }
macro_rules! variants { ($($a:ident)*) => { action!($($a)*); } }
include!("action_variants.rs");
impl Drop for Action { #[inline(never)] fn drop(&mut self) { std::hint::black_box(self); } }
impl<'de> Deserialize<'de> for Action {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let n = std::hint::black_box(1u64);
        bulk!(n 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40
            41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80);
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Action;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("internally tagged enum Action") }
            fn visit_u8<E: de::Error>(self, v: u8) -> Result<Action, E> { if v == 0 { Ok(Action::V0([std::hint::black_box(0); 29])) } else { Err(E::invalid_type(de::Unexpected::Unsigned(v as u64), &self)) } }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Action, A::Error> { let v = a.next_element::<u64>()?.ok_or_else(|| de::Error::invalid_length(0, &self))?; Ok(Action::V0([std::hint::black_box(v); 29])) }
        }
        d.deserialize_any(V)
    }
}
/// Where the transaction came from: an EVM block or the broadcaster's address.
#[derive(De)] pub enum DelayedActionBroadcaster { Evm(AlloyB256), Broadcaster(User) }
#[derive(De)] pub struct DelayedAction {
    pub user: User, pub action: Action, pub id: small::DelayedActionId, pub is_frontend: bool, pub expires_after: Option<u64>, pub broadcaster: DelayedActionBroadcaster,
}
#[derive(De)] pub struct ActionDelayer {
    pub delayed_actions: L1Map<Time, Vec<DelayedAction>>, pub user_to_n_delayed_actions: L1Map<User, usize>, #[serde(default)] pub ldb: L1Map<User, Time>,
    pub n_total_delayed_actions: usize, pub max_n_delayed_actions: usize, #[serde(default = "unit_scale")] pub delay_scale: f64,
}
#[derive(De)] #[serde(rename_all = "camelCase", deny_unknown_fields)] pub struct NewFeeSchedule {
    pub rates: Option<FeeRateMap>, pub tiers: Option<trackers::FeeTiers>, pub referral_discount: Option<f64>, pub referrer_keep: Option<f64>, pub destination: Option<User>,
    pub extra_destination_fractions: Option<L1Map<User, f64>>, pub stake_discount_tiers: Option<trackers::StakeDiscountTiers>, pub weigh_spot_volume_double: Option<bool>,
}
fn both<T: de::DeserializeOwned>(b: &[u8]) { use_it::<T>(b); use_it::<Option<T>>(b); }
pub fn run(b: &[u8]) {
    both::<ExchangeMisc>(b); both::<PublisherVisorVersionReport>(b); both::<Range>(b); both::<Point>(b); both::<Hyperliquidity>(b);
    both::<DelayedAction>(b); both::<ActionDelayer>(b); both::<NewFeeSchedule>(b);
    std::hint::black_box(FIRST_YEAR.unix_millis());
}
