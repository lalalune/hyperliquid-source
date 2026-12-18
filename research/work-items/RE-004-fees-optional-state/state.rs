// SPDX-License-Identifier: MIT
#![deny(unsafe_op_in_unsafe_fn)]
use serde::Deserialize as De;
#[derive(De)]
pub struct FeeRateMapSerde(pub [f64; 4]);
#[derive(De, Default)]
#[serde(from = "FeeRateMapSerde")]
pub struct FeeRateMap(pub [f64; 4]);
impl From<FeeRateMapSerde> for FeeRateMap {
    fn from(x: FeeRateMapSerde) -> Self {
        // Preserve wire order. Only ordinal positions are established.
        let [a, b, c, d] = x.0;
        Self([a, b, c, d])
    }
}
#[derive(De, Default)]
pub struct Boms(pub f64);
#[derive(De)]
pub struct Date(pub chrono::NaiveDate);
#[derive(De)]
pub struct FeeTrial {
    #[serde(default)]
    pub b: FeeRateMap,
    #[serde(default)]
    pub n: FeeRateMap,
    pub e: Date,
}
#[derive(De)]
pub struct UserFeeState {
    #[serde(default)]
    pub r: FeeRateMap,
    #[serde(default)]
    pub b: Boms,
    #[serde(default)]
    pub t: Option<FeeTrial>,
    #[serde(default)]
    pub s: f64,
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type D<'a> = serde_json::Deserializer<serde_json::de::StrRead<'a>>;
type Read<T> = fn(&'static mut D<'static>) -> Result<T, serde_json::Error>;
#[unsafe(no_mangle)]
pub static READ: Read<Option<UserFeeState>> = De::deserialize;
// A second deserializer gives std::io::Error cleanup another user in the
// serde_json codegen unit. This is build context only, not a target record.
#[cfg(io_context)]
#[derive(De)]
pub struct Event {
    pub id: u64,
    #[serde(skip)]
    pub error: Option<std::io::Error>,
}
#[cfg(io_context)]
#[unsafe(no_mangle)]
pub static SECOND: Read<Event> = De::deserialize;
fn main() {
    #[cfg(io_context)]
    std::hint::black_box(SECOND);
    std::hint::black_box(READ);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::error::Category;
    type State = Option<UserFeeState>;
    #[test]
    fn layout() {
        use std::mem::size_of;
        assert_eq!(size_of::<UserFeeState>(), 120);
        assert_eq!(size_of::<Result<State, serde_json::Error>>(), 128);
    }
    #[test]
    fn whitespace_and_consumption() {
        for ch in 0..=127u8 {
            let input = format!("{}null!", ch as char);
            let mut de = serde_json::Deserializer::from_str(&input);
            let v = State::deserialize(&mut de);
            if [9, 10, 13, 32].contains(&ch) {
                assert!(matches!(v, Ok(None)));
                assert!(de.end().is_err());
            } else {
                assert!(v.is_err());
            }
        }
        for input in ["", "\t ", "n", "nu", "nul"] {
            assert_eq!(
                serde_json::from_str::<State>(input)
                    .err()
                    .unwrap()
                    .classify(),
                Category::Eof
            );
        }
        for input in ["nx", "nux", "nulx", "nullx"] {
            assert_eq!(
                serde_json::from_str::<State>(input)
                    .err()
                    .unwrap()
                    .classify(),
                Category::Syntax
            );
        }
    }
    #[test]
    fn rate_width() {
        for rates in ["[]", "[1]", "[1,2]", "[1,2,3]"] {
            let input = format!(r#"{{"r":{rates}}}"#);
            let error = serde_json::from_str::<State>(&input).err().unwrap();
            assert!(error.to_string().contains("expected an array of length 4"));
        }
        assert!(serde_json::from_str::<State>(r#"{"r":[1,2,3,4,5]}"#).is_err());
    }
    #[test]
    fn fields() {
        for input in ["{}", "[]"] {
            let x = serde_json::from_str::<State>(input).unwrap().unwrap();
            assert_eq!((x.r.0, x.b.0, x.s), ([0.; 4], 0., 0.));
            assert!(x.t.is_none());
        }
        for input in [
            r#"{"r":[1,2,3,4],"b":5,"s":6,"t":{"e":"2000-02-29"}}"#,
            r#"[[1,2,3,4],5,{"e":"2000-02-29"},6]"#,
        ] {
            let x = serde_json::from_str::<State>(input).unwrap().unwrap();
            assert_eq!((x.r.0, x.b.0, x.s), ([1., 2., 3., 4.], 5., 6.));
            assert_eq!(x.t.unwrap().e.0.to_string(), "2000-02-29");
        }
        for input in [
            r#"{"r":[1,2,3]}"#,
            r#"{"b":1,"b":1}"#,
            r#"{"s":null}"#,
            r#"{"t":{}}"#,
        ] {
            assert!(serde_json::from_str::<State>(input).is_err());
        }
    }
}
