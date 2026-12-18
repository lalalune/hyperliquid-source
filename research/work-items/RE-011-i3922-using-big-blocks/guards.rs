
#[cfg(test)]
mod address_checks {
    use super::at_1f2ab10::ParamsObject;
    fn parse(raw: &str) -> serde_json::Result<ParamsObject> {
        serde_json::from_str(raw)
    }
    #[test]
    fn address_fields() {
        let a = "0x1122334455667788990011223344556677889900";
        let valid = format!(r#"{{"extra":[0],"address":"{a}"}}"#);
        assert!(parse(&valid).is_ok());
        assert!(parse(&format!(r#"["{a}"]"#)).is_ok());
        for raw in ["{}", r#"{"Address":0}"#] {
            assert!(parse(raw).err().unwrap().to_string().starts_with("missing field `address`"));
        }
        let twice = format!(r#"{{"address":"{a}","address":null}}"#);
        assert!(parse(&twice).err().unwrap().to_string().starts_with("duplicate field `address`"));
        for raw in ["[]", r#"{"address":null}"#, r#"{"address":"0x00"}"#] {
            assert!(parse(raw).is_err());
        }
    }
}

#[cfg(test)]
mod storage_checks {
    use super::JsonStorageKey::{self, Fixed, Quantity};
    use alloy_primitives::U256;

    #[test]
    fn storage_key_alternatives() {
        fn read(raw: &str) -> serde_json::Result<JsonStorageKey> { serde_json::from_str(raw) }
        let array = serde_json::to_string(&[255u8; 32]).unwrap();
        assert!(matches!(read(&array), Ok(Fixed(key)) if key.as_slice() == [255u8; 32]));
        assert!(serde_json::from_str::<alloy_serde::JsonStorageKey>(&array).is_err());
        let padded = format!(r#""0x{}""#, "00".repeat(32));
        assert!(matches!(read(&padded), Ok(Fixed(key)) if key.is_zero()));
        assert!(matches!(read(r#""0x1""#), Ok(Quantity(key)) if key == U256::from(1)));
        let bad = read("null").err().unwrap().to_string();
        assert!(bad.starts_with("data did not match any variant of untagged enum JsonStorageKey"));
        for n in [31, 33] {
            assert!(read(&serde_json::to_string(&vec![255u8; n]).unwrap()).is_err());
        }
        assert!(read(&array.replacen("255", "256", 1)).is_err());
        for n in [0, 1, u64::MAX] {
            assert!(matches!(read(&n.to_string()), Ok(Quantity(key)) if key == U256::from(n)));
        }
        for raw in ["-0", "-1", "1.0", "1e0", "18446744073709551616", "null"] {
            assert!(read(raw).is_err(), "{raw}");
        }
    }
}
