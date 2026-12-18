use serde::Serialize;

macro_rules! nonce_actions {
    ($($name:ident),+ $(,)?) => {$(
        #[derive(Default, Serialize)]
        struct $name {
            nonce: u64,
            field1: u64,
            field2: u64,
            field3: u64,
            field4: u64,
            field5: u64,
            field6: u64,
            field7: u64,
        }
    )+};
}

nonce_actions!(NonceAction0, NonceAction1, NonceAction2, NonceAction3,
               NonceAction4, NonceAction5, NonceAction6, NonceAction7);

fn retain_constant_key_helper() {
    let mut serializer = serde_json::Serializer::pretty(Vec::new());
    let mut compound = serde::Serializer::serialize_struct(&mut serializer, "NonceAction", 1).unwrap();
    serde_json::ser::serialize_nonce_field(&mut compound, &42).unwrap();
    serde::ser::SerializeStruct::end(compound).unwrap();
    let encoded = serializer.into_inner();
    assert_eq!(encoded, b"{\n  \"nonce\": 42\n}");
    std::hint::black_box(encoded);
}

fn retain_runtime_key_helper() {
    let key = std::env::args().nth(1).unwrap_or_else(|| "runtime".to_owned());
    let mut serializer = serde_json::Serializer::pretty(Vec::new());
    let mut compound = serde::Serializer::serialize_map(&mut serializer, Some(1)).unwrap();
    serde::ser::SerializeMap::serialize_key(&mut compound, key.as_str()).unwrap();
    serde::ser::SerializeMap::serialize_value(&mut compound, &42_u64).unwrap();
    serde::ser::SerializeMap::end(compound).unwrap();
    std::hint::black_box(serializer.into_inner());
}

fn main() {
    retain_constant_key_helper();
    retain_runtime_key_helper();
    std::hint::black_box(serde_json::to_string_pretty::<NonceAction0> as fn(&NonceAction0) -> _);
    std::hint::black_box(serde_json::to_string_pretty::<NonceAction1> as fn(&NonceAction1) -> _);
    std::hint::black_box(serde_json::to_string_pretty::<NonceAction2> as fn(&NonceAction2) -> _);
    std::hint::black_box(serde_json::to_string_pretty::<NonceAction3> as fn(&NonceAction3) -> _);
    std::hint::black_box(serde_json::to_string_pretty::<NonceAction4> as fn(&NonceAction4) -> _);
    std::hint::black_box(serde_json::to_string_pretty::<NonceAction5> as fn(&NonceAction5) -> _);
    std::hint::black_box(serde_json::to_string_pretty::<NonceAction6> as fn(&NonceAction6) -> _);
    std::hint::black_box(serde_json::to_string_pretty::<NonceAction7> as fn(&NonceAction7) -> _);
}

#[cfg(test)]
mod tests {
    fn encode_nonce(value: u64) -> Vec<u8> {
        let mut serializer = serde_json::Serializer::pretty(Vec::new());
        let mut compound = serde::Serializer::serialize_struct(&mut serializer, "NonceAction", 1).unwrap();
        serde_json::ser::serialize_nonce_field(&mut compound, &value).unwrap();
        serde::ser::SerializeStruct::end(compound).unwrap();
        serializer.into_inner()
    }

    #[test]
    fn nonce_boundaries() {
        assert_eq!(encode_nonce(0), b"{\n  \"nonce\": 0\n}");
        assert_eq!(encode_nonce(1), b"{\n  \"nonce\": 1\n}");
        assert_eq!(encode_nonce(u64::MAX), b"{\n  \"nonce\": 18446744073709551615\n}");
    }

    #[test]
    fn runtime_key_is_not_black_boxed() {
        let key = String::from("runtime");
        let mut serializer = serde_json::Serializer::pretty(Vec::new());
        let mut compound = serde::Serializer::serialize_map(&mut serializer, Some(1)).unwrap();
        serde::ser::SerializeMap::serialize_key(&mut compound, key.as_str()).unwrap();
        serde::ser::SerializeMap::serialize_value(&mut compound, &42_u64).unwrap();
        serde::ser::SerializeMap::end(compound).unwrap();
        assert_eq!(serializer.into_inner(), b"{\n  \"runtime\": 42\n}");
    }

    #[test]
    fn non_map_state_is_rejected() {
        let mut serializer = serde_json::Serializer::pretty(Vec::new());
        let mut compound = serde_json::ser::Compound::RawValue { ser: &mut serializer };
        assert!(serde_json::ser::serialize_nonce_field(&mut compound, &0).is_err());
    }
}
