//! Pretty JSON of the daily fee rates: daily.rs of RE-004-node115-fees-day-rates with the date in a newtype.
#![forbid(unsafe_code)]
use serde::Serialize;
pub mod zero {
    pub fn zero_arr(r: &[f64; 4]) -> bool {
        (r[0], r[1], r[2], r[3]) == (0.0, 0.0, 0.0, 0.0)
    }
}
pub mod vip {
    use serde::Serialize;
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct Frac(pub f64);
    #[derive(Clone, Copy, Debug)]
    pub struct Day(pub chrono::NaiveDate);
    impl Serialize for Day {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            self.0.serialize(s)
        }
    }
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct FeeRateMapSerde(pub [f64; 4]);
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct FeeRateMap {
        pub rates: [f64; 4],
    }
    #[inline(never)]
    fn serialize_rates<S: serde::Serializer>(
        s: S,
        rates: &FeeRateMapSerde,
    ) -> Result<S::Ok, S::Error> {
        rates.serialize(s)
    }
    impl Serialize for FeeRateMap {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            serialize_rates(s, &FeeRateMapSerde::from(*self))
        }
    }
    impl From<FeeRateMap> for FeeRateMapSerde {
        fn from(m: FeeRateMap) -> Self {
            FeeRateMapSerde([m.rates[0], m.rates[1], m.rates[2], m.rates[3]])
        }
    }
    fn zero_map(m: &FeeRateMap) -> bool {
        crate::zero::zero_arr(&m.rates)
    }
    impl FeeRateMap {
        pub fn is_zero(&self) -> bool {
            crate::zero::zero_arr(&self.rates)
        }
    }
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct DayRates {
        #[serde(rename = "b", skip_serializing_if = "zero_map")]
        pub b: FeeRateMap,
        #[serde(rename = "n", skip_serializing_if = "zero_map")]
        pub n: FeeRateMap,
        #[serde(rename = "e")]
        pub e: Day,
    }
    fn fr_zero(x: &Frac) -> bool {
        x.0 == 0.0
    }
    fn f_zero(x: &f64) -> bool {
        *x == 0.0
    }
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct DayParent {
        #[serde(rename = "r", skip_serializing_if = "FeeRateMap::is_zero")]
        pub r: FeeRateMap,
        #[serde(rename = "b", skip_serializing_if = "fr_zero")]
        pub b: Frac,
        #[serde(rename = "t", skip_serializing_if = "Option::is_none")]
        pub t: Option<DayRates>,
        #[serde(rename = "s", skip_serializing_if = "f_zero")]
        pub s: f64,
    }
}
#[inline(never)]
pub fn ser_json_pretty<T: Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec_pretty(v).unwrap()
}
fn run() {
    let dr = std::hint::black_box(vip::DayRates {
        b: vip::FeeRateMap { rates: [1.0; 4] },
        n: vip::FeeRateMap { rates: [0.0; 4] },
        e: vip::Day(chrono::NaiveDate::from_ymd_opt(2024, 1, 2).unwrap()),
    });
    let dp = std::hint::black_box(vip::DayParent {
        r: vip::FeeRateMap { rates: [1.0; 4] },
        b: vip::Frac(0.5),
        t: Some(dr),
        s: 0.25,
    });
    std::hint::black_box(ser_json_pretty(&dp).len() + ser_json_pretty(&dr).len());
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    run();
}

#[cfg(test)]
mod tests {
    use super::{ser_json_pretty, vip::*};
    fn map(rates: [f64; 4]) -> FeeRateMap {
        FeeRateMap { rates }
    }
    fn base() -> DayParent {
        DayParent {
            r: map([-0.; 4]),
            b: Frac(0.),
            t: None,
            s: -0.,
        }
    }
    fn day() -> DayRates {
        DayRates {
            b: map([0.; 4]),
            n: map([-0.; 4]),
            e: Day(chrono::NaiveDate::from_ymd_opt(2024, 2, 29).unwrap()),
        }
    }
    #[test]
    fn zero_and_optional() {
        assert_eq!(std::mem::size_of::<DayParent>(), 120);
        assert_eq!(std::mem::offset_of!(DayParent, t), 40);
        assert_eq!(std::mem::offset_of!(DayRates, e), 64);
        assert_eq!(std::mem::size_of::<Option<DayRates>>(), 72);
        assert_eq!(ser_json_pretty(&base()), b"{}");
        let parent = DayParent {
            t: Some(day()),
            ..base()
        };
        assert_eq!(
            ser_json_pretty(&parent),
            b"{\n  \"t\": {\n    \"e\": \"2024-02-29\"\n  }\n}"
        );
    }
    #[test]
    fn packed_nonzero() {
        for k in 0..4 {
            for x in [f64::NAN, f64::INFINITY, f64::from_bits(1), -1.0] {
                let mut v = day();
                v.n.rates[k] = x;
                let bytes = ser_json_pretty(&v);
                assert!(bytes.starts_with(b"{\n  \"n\": ["));
                let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(val["n"].as_array().unwrap().len(), 4);
                assert_eq!(val["n"][k].is_null(), !x.is_finite());
                assert_eq!(val["e"], "2024-02-29");
            }
        }
    }
    #[test]
    fn parent_key_and_lane_order() {
        let mut t = day();
        t.b = map([1., 2., 3., 4.]);
        t.n = t.b;
        let v = DayParent {
            r: t.b,
            b: Frac(-1.),
            t: Some(t),
            s: 0.5,
        };
        let text = String::from_utf8(ser_json_pretty(&v)).unwrap();
        let order: Vec<_> = text
            .lines()
            .filter_map(|line| line.trim().split_once("\": "))
            .map(|(key, _)| key.trim_start_matches('"'))
            .collect();
        assert_eq!(order, ["r", "b", "t", "b", "n", "e", "s"]);
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["r"], serde_json::json!([1., 2., 3., 4.]));
    }
}
