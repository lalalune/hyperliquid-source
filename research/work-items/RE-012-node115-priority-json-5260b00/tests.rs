#[cfg(test)]
mod priority_tests {
    use super::{at_5260b00::NodeGossipPriorityConfig as Config, TreeMap};

    #[test]
    fn missing_fields_and_unknown_keys() {
        for (input, enabled) in [
            ("{}", false),
            ("[]", false),
            ("[true]", true),
            (r#"{"enabled":true,"other":[1,2]}"#, true),
        ] {
            let config: Config = serde_json::from_str(input).unwrap();
            assert_eq!(config.enabled, enabled);
            assert!(matches!(config.ip_to_override_index.0, TreeMap::Small(v) if v.is_empty()));
        }
    }

    #[test]
    fn rejects_duplicate_and_invalid_flag() {
        for input in [
            r#"{"enabled":false,"enabled":true}"#,
            r#"{"enabled":1}"#,
            "[null]",
        ] {
            assert!(serde_json::from_str::<Config>(input).is_err());
        }
    }
}
