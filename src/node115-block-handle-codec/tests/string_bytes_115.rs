use node115_block_handle_codec::{to_string_bytes, BlockHandle};

#[test]
fn preserves_binary_length_and_formats_wire_order() {
    let handle = BlockHandle {
        offset: 0,
        size: 0xabc,
    };
    assert_eq!(to_string_bytes(handle, false), [0, 0xbc, 0x15]);
    assert_eq!(to_string_bytes(handle, true), b"00BC15");
}

#[test]
fn crosses_inline_string_boundary_without_a_terminator() {
    for width in [5, 6, 10] {
        let handle = BlockHandle {
            offset: u64::MAX,
            size: 1 << (7 * (width - 1)),
        };
        let mut raw = vec![0xff; 9];
        raw.push(1);
        raw.extend(vec![0x80; width - 1]);
        raw.push(1);
        assert_eq!(to_string_bytes(handle, false), raw);
        let expected = format!("{}01{}01", "FF".repeat(9), "80".repeat(width - 1));
        assert_eq!(to_string_bytes(handle, true), expected.as_bytes());
    }
}
