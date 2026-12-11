use node115_base::{
    address_text::parse_address20,
    cid::build_address_rows,
    shortstring_intern::{KeyCache, Path},
};

#[test]
fn address_body_length_prefix_and_hex_pairs() {
    let digits = "1234567890aBcDEF1234567890aBcDEF12345678";
    let expected = [
        0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd,
        0xef, 0x12, 0x34, 0x56, 0x78,
    ];
    for prefix in ["", "0x", "0", "000", "0x00000"] {
        assert_eq!(parse_address20(&format!("{prefix}{digits}")), Ok(expected));
    }
    for prefix in ["0X", "1", "0x001", " 0x", "0x0x"] {
        assert!(parse_address20(&format!("{prefix}{digits}")).is_err());
    }
    for pair in ["+1", "-1", " g", "F ", "0x", "zz"] {
        let invalid = format!("{}{pair}", &digits[..38]);
        assert!(parse_address20(&invalid).is_err());
    }
    assert!(parse_address20(&digits[1..]).is_err());
    assert_eq!(parse_address20(&"0".repeat(41)), Ok([0; 20]));
}

#[test]
fn row_failure_preserves_the_existing_key_order() {
    let mut cache = KeyCache::new();
    let name = "long contract registry label";
    let later = "unvisited contract registry label";
    let valid = "ab".repeat(20);
    let result = build_address_rows(
        &mut cache,
        [
            ("first", valid.as_str()),
            (name, ""),
            (later, valid.as_str()),
        ],
    );
    assert_eq!(result.unwrap_err().index, 1);
    assert_eq!(cache.key_for(name).path, Path::Hit);
    assert_eq!(cache.key_for(later).path, Path::MissInserted);
}
