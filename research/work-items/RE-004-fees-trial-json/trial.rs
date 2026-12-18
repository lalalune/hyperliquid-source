// SPDX-License-Identifier: MIT
// Included after the state model with its derived FeeRateMap default removed.
// Test a per-lane default implementation. The initial zeroes are redundant
// for f64 but the loop affects how rustc optimizes the enclosing visitor.
impl Default for FeeRateMap {
    fn default() -> Self {
        let mut entries = [0.0; 4];
        for rate in &mut entries {
            *rate = f64::default();
        }
        Self(entries)
    }
}

#[cfg(test)]
mod trial_controls {
    use super::*;

    #[test]
    fn maps_and_sequences() {
        let x: FeeTrial = serde_json::from_str(r#"{"e":"2000-02-29","extra":[{}]}"#).unwrap();
        assert_eq!(x.b.0.map(f64::to_bits), [0; 4]);
        assert_eq!(x.n.0.map(f64::to_bits), [0; 4]);
        for input in [
            r#"{"n":[5,6,7,8],"e":"2000-02-29","b":[1,2,3,-0.0]}"#,
            r#"[[1,2,3,-0.0],[5,6,7,8],"2000-02-29"]"#,
        ] {
            let x: FeeTrial = serde_json::from_str(input).unwrap();
            assert_eq!(x.b.0.map(f64::to_bits), [1.0, 2.0, 3.0, -0.0].map(f64::to_bits));
            assert_eq!(x.n.0, [5.0, 6.0, 7.0, 8.0]);
            assert_eq!(x.e.0.to_string(), "2000-02-29");
        }
    }

    #[test]
    fn errors() {
        for input in [
            "{}", "[]", "[[0,0,0,0],[0,0,0,0]]",
            r#"{"e":"1900-02-29"}"#,
            r#"{"b":[0,1,2],"e":"2000-01-01"}"#,
            r#"{"n":[0,1,2,3,4],"e":"2000-01-01"}"#,
            r#"{"e":"2000-02-29","e":"2000-03-01"}"#,
        ] {
            assert!(serde_json::from_str::<FeeTrial>(input).is_err(), "{input}");
        }
    }
}
