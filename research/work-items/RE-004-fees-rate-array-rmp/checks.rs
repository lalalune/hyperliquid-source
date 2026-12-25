// SPDX-License-Identifier: MIT
#[test]
fn rate_map_wire() {
    use rmp_serde::config::BytesMode::*;
    let cases = [
        [0, 1, 0x8000_0000_0000_0000, 0x8000_0000_0000_0001],
        [
            0x3ff0_0000_0000_0000,
            0xbfe0_0000_0000_0000,
            0x0010_0000_0000_0000,
            0x7fef_ffff_ffff_ffff,
        ],
        [
            0xfff0_0000_0000_0000,
            0x7ff0_0000_0000_0000,
            0x7ff8_0000_0000_0001,
            0xfff8_0000_0000_0002,
        ],
    ];
    let mut encodings = 0;
    for words in cases {
        let [a, b, c, d] = words.map(f64::from_bits);
        let value = FeeRateMapSerde([a, b, c, d]);
        let mut expected = vec![0x94];
        for word in words {
            expected.push(0xcb);
            expected.extend(word.to_be_bytes());
        }
        assert_eq!(expected.len(), 37);
        for cap in 0..=38 {
            for mode in [Normal, ForceIterables, ForceAll] {
                let mut out = rmp_serde::Serializer::new(Vec::with_capacity(cap)).with_bytes(mode);
                value.serialize(&mut out).unwrap();
                assert_eq!(out.into_inner(), expected);
                let mut buf = Vec::with_capacity(cap);
                value
                    .serialize(&mut rmp_serde::Serializer::new(&mut buf).with_bytes(mode))
                    .unwrap();
                assert_eq!(buf, expected);
                encodings += 2;
            }
        }
        let mut bytes = Vec::new();
        let mut s = rmp_serde::Serializer::new(&mut bytes);
        let error = serde::Serializer::serialize_newtype_struct(&mut s, "_ExtStruct", &value.0)
            .unwrap_err();
        assert!(matches!(
            error,
            rmp_serde::encode::Error::InvalidDataModel("expected i8 and bytes")
        ));
        assert!(bytes.is_empty());
        let mut owned = rmp_serde::Serializer::new(Vec::new());
        let error = serde::Serializer::serialize_newtype_struct(&mut owned, "_ExtStruct", &value.0)
            .unwrap_err();
        assert!(matches!(
            error,
            rmp_serde::encode::Error::InvalidDataModel("expected i8 and bytes")
        ));
        assert!(owned.into_inner().is_empty());
        assert_ne!(rmp_serde::to_vec(&[a, b, c]).unwrap(), expected);
        assert_ne!(rmp_serde::to_vec(&[b, a, c, d]).unwrap(), expected);
    }
    assert_eq!(encodings, 702);
}
