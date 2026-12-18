#![forbid(unsafe_code)]
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[cfg(owned)]
#[derive(Serialize)]
struct Coin(String);
#[cfg(borrowed)]
type Coin = &'static str;
#[repr(transparent)]
struct Amount(f64);
impl Serialize for Amount {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&decimal(self.0))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SpotAssetCtxApi {
    prev_day_px: Amount,
    day_ntl_vlm: Amount,
    mark_px: Amount,
    mid_px: Option<Amount>,
    circulating_supply: Amount,
    coin: Coin,
    total_supply: Amount,
    day_base_vlm: Amount,
}

#[inline(never)]
fn decimal(x: f64) -> String {
    let mut s = format!("{x:.10}");
    while s.ends_with("0") && !s.ends_with(".0") {
        s.pop();
    }
    if s == "-0.0" {
        "0.0".to_owned()
    } else {
        s
    }
}
struct Time(u64);
impl Serialize for Time {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.collect_str(&self.0)
    }
}
struct One<'a> {
    key: &'a str,
    rows: Vec<SpotAssetCtxApi>,
}

impl Serialize for One<'_> {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        let mut map = ser.serialize_map(Some(3))?;
        map.serialize_entry(self.key, &self.rows)?;
        map.serialize_entry("ctx", &self.rows)?;
        map.serialize_entry("time", &Time(1))?;
        map.end()
    }
}
#[inline(never)]
pub fn exercise(key: &str) {
    #[derive(Serialize)]
    struct EnvChain {
        first: SpotAssetCtxApi,
        second: SpotAssetCtxApi,
        third: SpotAssetCtxApi,
        fourth: SpotAssetCtxApi,
        a: Amount,
        b: Amount,
        c: Option<Amount>,
        d: Option<Amount>,
        #[serde(rename = "spotAssetCtxs")]
        fifth: Vec<SpotAssetCtxApi>,
    }
    #[inline(never)]
    fn rows(data: &EnvChain) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(data)
    }
    black_box(rows as fn(&_) -> _);
    let data = One {
        key,
        rows: black_box(Vec::new()),
    };
    let _ = black_box(serde_json::to_vec(&data));
}
