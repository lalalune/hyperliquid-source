use alt_state_decode::L1Map;
use alt_state_decode::{spot_qty, Oid};

use alt_state_decode::exch::Spot;

#[derive(serde::Deserialize)]
pub struct Point {
    pub o: Option<Oid>,
    pub p: spot_qty::Px,
}

#[derive(serde::Deserialize)]
pub struct Range {
    pub order_sz: spot_qty::Sz,
    pub points: Vec<Point>,
}

#[derive(serde::Deserialize)]
#[serde(transparent)]
pub struct Entry(pub Option<Range>);
type Map = L1Map<Spot, Entry>;
const _: () = assert!(size_of::<(Spot, Entry)>() == 40);

#[derive(serde::Deserialize)]
pub struct Hyperliquidity {
    pub spot_to_range: Map,
    #[serde(default = "default_guard")]
    pub ensure_order_bucket_guard: BucketGuard,
}
#[inline(never)]
pub fn read(b: &[u8]) -> Result<Hyperliquidity, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
#[inline(never)]
pub fn json(b: &str) -> Result<Hyperliquidity, serde_json::Error> {
    serde_json::from_str(b)
}
use rmp_serde::decode::Error;
#[inline(never)]
pub fn skip(bytes: &[u8]) -> Result<serde::de::IgnoredAny, Error> {
    let mut decoder = rmp_serde::Deserializer::from_read_ref(bytes);
    serde::Deserializer::deserialize_seq(&mut decoder, serde::de::IgnoredAny)
}
#[derive(serde::Deserialize)]
pub struct BucketGuard(pub BucketGuardInner);
#[derive(serde::Deserialize)]
pub struct BucketGuardInner {
    pub last_bucket: u64,
    pub bucket_millis: std::num::NonZeroU64,
}

unsafe extern "Rust" {
    fn timestamp_millis(t: &chrono::NaiveDateTime) -> u64;
}

fn default_guard() -> BucketGuard {
    const START: chrono::NaiveDateTime = chrono::NaiveDate::from_ymd_opt(1971, 1, 1)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap();
    // SAFETY: guard.rs exports this function with the same Rust ABI,
    // target and Chrono build. START is a valid, shared UTC timestamp.
    BucketGuard(BucketGuardInner {
        last_bucket: unsafe { timestamp_millis(&START) } / 3000,
        bucket_millis: std::num::NonZeroU64::new(3000).unwrap(),
    })
}
