
#[test]
fn binary_and_readable_u128() {
    for value in [0, 1, 1 << 64, 0x01020304050607081112131415161718, u128::MAX] {
        let mut binary = rmp_serde::Serializer::new(Vec::new());
        wide::serialize(&value, &mut binary).unwrap();
        let bytes = binary.into_inner();
        assert_eq!(&bytes[..2], &[0xc4, 16]);
        assert_eq!(&bytes[2..], &value.to_be_bytes());
        let mut text = rmp_serde::Serializer::new(Vec::new()).with_human_readable();
        wide::serialize(&value, &mut text).unwrap();
        let encoded = text.into_inner();
        let expected = format!("{value:#x}");
        let actual: String = rmp_serde::from_slice(&encoded).unwrap();
        assert_eq!(actual, expected);
    }
}
