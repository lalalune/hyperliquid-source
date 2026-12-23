//! Behaviour of the readers whose field types are complete. Expected messages are texts of #115.
use crate::structs::*;
use serde::de::DeserializeOwned;

fn read<T: DeserializeOwned>(text: &str) -> Result<T, String> { serde_json::from_str(text).map_err(|e| e.to_string()) }
fn fails<T: DeserializeOwned>(text: &str, message: &str) {
    let error = read::<T>(text).err().expect(text);
    assert!(error.starts_with(message), "{text}: {error}");
}

#[cfg(not(feature = "second"))]
mod first {
    use super::*;
    use super::{at_1e722f0::BucketLimits, at_1e73a40::PriorityRateDelayParams, at_1ebee30::StakeDiscount, at_1f31100::RawMarginTier,
                at_1f32740::Hardfork, at_1f90020::Hip3ApprovedUserState};

    #[test]
    fn object_and_list() {
        for text in [r#"{"version":7,"round":9}"#, r#"{ "round" : 9, "other": [{}], "version" : 7 }"#, "[7, 9]"] {
            let v: Hardfork = read(text).unwrap();
            assert_eq!((v.version, v.round), (7, 9));
        }
    }
    #[test]
    fn errors() {
        fails::<Hardfork>("{}", "missing field `version`");
        fails::<Hardfork>(r#"{"version":7}"#, "missing field `round`");
        fails::<Hardfork>(r#"{"version":7,"version":7}"#, "duplicate field `version`");
        fails::<Hardfork>("[7]", "invalid length 1, expected struct Hardfork with 2 elements");
        fails::<Hardfork>("[7,9,1]", "trailing characters");
        fails::<Hardfork>("true", "invalid type: boolean `true`, expected struct Hardfork");
    }
    #[test]
    fn aliases() {
        for name in ["boms", "boms_staked", "bps_of_max_supply_staked"] {
            let v: StakeDiscount = read(&format!(r#"{{"{name}":1.5,"discount":0.25}}"#)).unwrap();
            assert_eq!((v.boms.0, v.discount.0), (1.5, 0.25));
        }
        fails::<StakeDiscount>(r#"{"boms":1,"boms_staked":1}"#, "duplicate field `boms`");
    }
    #[test]
    fn defaults() {
        let v: BucketLimits = read(r#"{"m":3}"#).unwrap();
        assert_eq!((v.n, v.m.get()), (0, 3));
        fails::<BucketLimits>(r#"{"n":3}"#, "missing field `m`");
        fails::<BucketLimits>(r#"{"m":0}"#, "invalid value: integer `0`, expected a nonzero u64");
        let v: Hip3ApprovedUserState = read("{}").unwrap();
        assert_eq!((v.r, v.b), (false, false));
        let v: Hip3ApprovedUserState = read(r#"{"b":true}"#).unwrap();
        assert_eq!((v.r, v.b), (false, true));
    }
    #[test]
    fn durations() {
        let v: PriorityRateDelayParams = read(r#"{"d":0,"D":2.5,"r":1}"#).unwrap();
        assert_eq!((v.d.0, v.D.0, v.r, v.b, v.a, v.A), (0.0, 2.5, 1.0, None, false, None));
        fails::<PriorityRateDelayParams>(r#"{"d":-1,"D":2,"r":1}"#, "invalid Duration");
    }
    #[test]
    fn small_numbers() {
        assert_eq!(read::<RawMarginTier>(r#"{"lowerBound":1,"maxLeverage":40}"#).unwrap().maxLeverage.0.get(), 40);
        fails::<RawMarginTier>(r#"{"lowerBound":1,"maxLeverage":256}"#, "invalid value: integer `256`");
    }
}
