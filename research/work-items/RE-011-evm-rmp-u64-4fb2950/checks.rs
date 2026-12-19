
#[test]
fn binary_and_readable_u64() {
    for value in [0, 1, 1 << 32, 0x0102030405060708, u64::MAX] {
        let mut binary = rmp_serde::Serializer::new(Vec::new());
        quantity::serialize(&value, &mut binary).unwrap();
        let bytes = binary.into_inner();
        assert_eq!(&bytes[..2], &[0xc4, 8]);
        assert_eq!(&bytes[2..], &value.to_be_bytes());
        let mut text = rmp_serde::Serializer::new(Vec::new()).with_human_readable();
        quantity::serialize(&value, &mut text).unwrap();
        let encoded = text.into_inner();
        let expected = format!("{value:#x}");
        let actual: String = rmp_serde::from_slice(&encoded).unwrap();
        assert_eq!(actual, expected);
    }
}
