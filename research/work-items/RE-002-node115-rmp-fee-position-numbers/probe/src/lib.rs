#![allow(dead_code)]
use serde::Deserialize;
use std::hint::black_box;
use std::num::{NonZeroU32, NonZeroI32};

#[derive(Deserialize)]
struct Date(NonZeroI32);

#[derive(Deserialize)]
struct FeeRateMapSerde([f64; 4]);

#[derive(Deserialize, Default)]
#[serde(from = "FeeRateMapSerde")]
struct FeeRateMap {
    a: f64,
    b: f64,
    c: f64,
    d: f64,
}

impl From<FeeRateMapSerde> for FeeRateMap {
    fn from(value: FeeRateMapSerde) -> Self {
        let [a, b, c, d] = value.0;
        Self { a, b, c, d }
    }
}

#[derive(Deserialize)]
struct FeeTrial {
    #[serde(default)]
    b: FeeRateMap,
    #[serde(default)]
    n: FeeRateMap,
    e: Date,
}

#[derive(Deserialize, Default)]
struct Szi(i64);
#[derive(Deserialize, Default)]
struct Ntli(i64);
#[derive(Deserialize, Default)]
struct Ntl(u64);

#[derive(Deserialize)]
struct RawLeverage(NonZeroU32);

#[derive(Deserialize)]
struct MarginTableId(NonZeroU32);

#[derive(Deserialize, Default)]
#[serde(default)]
struct CumFunding {
    #[serde(rename = "a", alias = "all_time")]
    all_time: Ntli,
    #[serde(rename = "o", alias = "since_open")]
    since_open: Ntli,
    #[serde(rename = "c", alias = "since_change")]
    since_change: Ntli,
}

#[derive(Deserialize)]
enum Leverage {
    #[serde(rename = "C", alias = "Cross")]
    Cross(RawLeverage),
    #[serde(rename = "I", alias = "Isolated")]
    Isolated {
        #[serde(rename = "l", alias = "leverage")]
        leverage: RawLeverage,
        #[serde(rename = "u", alias = "raw_usd")]
        raw_usd: Ntli,
    },
}

impl Default for Leverage {
    fn default() -> Self {
        Self::Cross(RawLeverage(NonZeroU32::new(20).unwrap()))
    }
}

fn table_20() -> MarginTableId {
    MarginTableId(NonZeroU32::new(20).unwrap())
}

#[derive(Deserialize)]
struct Position {
    #[serde(rename = "s", alias = "szi", default)]
    szi: Szi,
    #[serde(rename = "l", alias = "leverage", default)]
    leverage: Leverage,
    #[serde(rename = "M", default = "table_20")]
    table: MarginTableId,
    #[serde(rename = "f", alias = "cum_funding", default)]
    cum_funding: CumFunding,
    #[serde(rename = "e", alias = "entry_ntl", default)]
    entry_ntl: Ntl,
}

pub fn read(b: &[u8]) {
    let _ = black_box(rmp_serde::from_slice::<FeeTrial>(b));
    let _ = black_box(rmp_serde::from_slice::<Position>(b));
    let _ = black_box(rmp_serde::from_slice::<Option<FeeTrial>>(b));
    let _ = black_box(rmp_serde::from_slice::<Option<Position>>(b));
}
