use node115_hip3_disabled_record::{Mode, encode_schema_addresses};

#[test]
fn schema_read_extent_depends_on_final_tag() {
    let mut row = [0; 0xae];
    for len in 0..0x9a {
        assert!(encode_schema_addresses(&row[..len], Mode::Array).is_none());
    }
    let wire = encode_schema_addresses(&row[..0x9a], Mode::Array).unwrap();
    assert_eq!(
        wire.as_bytes(),
        b"\xd9\x2a0x0000000000000000000000000000000000000000\xc0\xc0"
    );
    row[0x84] = 1;
    row[0x99] = 1;
    for len in 0x9a..0xae {
        assert!(encode_schema_addresses(&row[..len], Mode::Map).is_none());
    }
    assert_eq!(
        encode_schema_addresses(&row, Mode::Map)
            .unwrap()
            .as_bytes()
            .len(),
        170
    );
}
