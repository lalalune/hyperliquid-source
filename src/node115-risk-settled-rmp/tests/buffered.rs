#[allow(dead_code)]
#[path = "../src/main.rs"]
mod model;

use model::OutcomeEntry;

#[test]
fn buffered_entry_string_boundaries() {
    use serde::ser::SerializeSeq;
    use serde::Serializer;

    // An unknown count makes rmp-serde buffer elements before writing the header.
    for (length, header) in [
        (31, &[0xbf][..]),
        (32, &[0xd9, 32]),
        (255, &[0xd9, 255]),
        (256, &[0xda, 1, 0]),
        (65535, &[0xda, 255, 255]),
        (65536, &[0xdb, 0, 1, 0, 0]),
    ] {
        let entry = OutcomeEntry {
            description: "é".repeat(length / 2) + &"x".repeat(length % 2),
            fee: f64::from_bits(0x7ff8_0000_0000_1234),
            ..Default::default()
        };
        let mut output = Vec::new();
        let mut writer = rmp_serde::Serializer::new(&mut output).with_struct_map();
        let mut seq = writer.serialize_seq(None).unwrap();
        seq.serialize_element(&entry).unwrap();
        seq.end().unwrap();

        let mut expected = vec![0x91, 0x83, 0xa1, b'o'];
        expected.extend(rmp_serde::to_vec_named(&entry.spec).unwrap());
        expected.extend(b"\xa1f\xcb\x7f\xf8\0\0\0\0\x12\x34\xa1d");
        expected.extend(header);
        expected.extend(entry.description.as_bytes());
        assert_eq!(output.len(), expected.len());
        assert!(output == expected, "description length {length}");
    }
}
