pub mod at_40be8a0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct OraclePx {
        #[serde(alias = "last_update_time", default)]
        pub u: Time,
        #[serde(alias = "px")]
        pub p: qty::Px,
        #[serde(alias = "daily_px")]
        pub d: qty::Px,
    }
}
mod qty {
    use serde::Serialize;
    include!("quantity.rs");
}
impl Default for qty::Px {
    fn default() -> Self {
        Self(qty::PxPriv(NonZeroU64::MIN))
    }
}
impl Default for at_40be8a0::OraclePx {
    fn default() -> Self {
        Self {
            u: Time::default(),
            p: Default::default(),
            d: Default::default(),
        }
    }
}

#[cfg(test)]
mod oracle_checks {
    use super::at_40be8a0::OraclePx;
    use serde_json::from_str;

    #[test]
    fn aliases_and_list_order() {
        for text in [
            r#"{"d":9,"extra":[{}],"p":1}"#,
            r#"{"px":1,"daily_px":9,"last_update_time":"1970-01-01T00:00:00"}"#,
            r#"["1970-01-01T00:00:00",1,9]"#,
        ] {
            let row: OraclePx = from_str(text).unwrap();
            assert_eq!(((row.p.0).0.get(), (row.d.0).0.get()), (1, 9));
        }
        assert_eq!(std::mem::size_of::<OraclePx>(), 32);
    }

    #[test]
    fn required_and_duplicate_fields() {
        for (text, message) in [
            (r#"{"daily_px":1}"#, "missing field `p`"),
            (r#"{"p":1}"#, "missing field `d`"),
            (r#"{"px":1,"p":2}"#, "duplicate field `p`"),
            (r#"{"d":1,"daily_px":2}"#, "duplicate field `d`"),
            (
                r#"{"u":"1970-01-01T00:00:00","last_update_time":0}"#,
                "duplicate field `u`",
            ),
            (r#"["1970-01-01T00:00:00"]"#, "invalid length 1"),
            (r#"["1970-01-01T00:00:00",1]"#, "invalid length 2"),
        ] {
            let err = from_str::<OraclePx>(text).err().expect(text);
            assert!(err.to_string().starts_with(message), "{err}");
        }
    }

    #[test]
    fn price_boundaries() {
        let row: OraclePx = from_str(r#"{"px":18446744073709551615,"d":1}"#).unwrap();
        assert_eq!((row.p.0).0.get(), u64::MAX);
        for bad in ["0", "-1", "null", "18446744073709551616"] {
            assert!(from_str::<OraclePx>(&format!(r#"{{"p":{bad},"d":1}}"#)).is_err());
        }
    }
}
