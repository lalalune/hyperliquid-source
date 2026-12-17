use evm::archive::write_wei_json;

#[test]
fn writes_quoted_lower_hex_at_every_limb_boundary() {
    let mut expected = String::new();
    for (limbs, first, zeros) in [
        ([0, 0, 0, 0], "0", 0),
        ([0xf, 0, 0, 0], "f", 0),
        ([0x10, 0, 0, 0], "10", 0),
        ([u64::MAX, 0, 0, 0], "ffffffffffffffff", 0),
        ([0, 1, 0, 0], "1", 16),
        ([0, 0, 1, 0], "1", 32),
        ([0, 0, 0, 1], "1", 48),
        (
            [u64::MAX; 4],
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            0,
        ),
    ] {
        expected.clear();
        write_wei_json(&mut expected, limbs).unwrap();
        assert_eq!(expected, format!("\"0x{first}{}\"", "0".repeat(zeros)));
    }
}

#[test]
fn retains_internal_zeroes_at_the_archive_value_boundary() {
    let mut record = String::from("{\n  \"wei\": ");
    write_wei_json(&mut record, [1, 0, 0xab, 0]).unwrap();
    record.push_str(",\n");
    assert_eq!(
        record,
        "{\n  \"wei\": \"0xab00000000000000000000000000000001\",\n"
    );
}
