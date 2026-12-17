//! Node #115 target-grounded and adversarial tests for `node115-u32-varint`
//! (`RE-005-node115-u32-reader-rust` / `RE-005-node115-u32-varint-reader`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_u32_varint::{ReadError, node115_u32_reader_probe, read_u32};

#[test]
fn decodes_all_valid_u32_varint_widths_and_noncanonical_forms() {
    let cases: &[(&[u8], u32, usize)] = &[
        (&[0, 0xaa], 0, 1),
        (&[250, 0xbb], 250, 1),
        (&[251, 0x00, 0x00, 0xcc], 0, 3),
        (&[251, 0xfb, 0x00], 251, 3),
        (&[251, 0xff, 0xff, 0xdd], u16::MAX as u32, 3),
        (&[252, 0x00, 0x00, 0x00, 0x00], 0, 5),
        (&[252, 0x78, 0x56, 0x34, 0x12, 0xee], 0x1234_5678, 5),
        (&[252, 0xff, 0xff, 0xff, 0xff], u32::MAX, 5),
    ];
    for &(input, expected, consumed) in cases {
        // Mode 0 (unlimited): does not mutate charged, ignores limit.
        let mut rem0 = input;
        let mut ch0 = 99;
        assert_eq!(read_u32(&mut rem0, 0, 0, &mut ch0), Ok(expected));
        assert_eq!(rem0, &input[consumed..]);
        assert_eq!(ch0, 99);

        // Mode 1 (limited): adds 4.
        let mut rem1 = input;
        let mut ch1 = 10;
        assert_eq!(read_u32(&mut rem1, 1, 14, &mut ch1), Ok(expected));
        assert_eq!(rem1, &input[consumed..]);
        assert_eq!(ch1, 14);
    }
}

#[test]
fn distinguishes_slow_and_fast_cursor_advance_on_invalid_markers() {
    for (marker, found_raw) in [(253u8, 3u8), (254u8, 4u8), (255u8, 12u8)] {
        // Slow path (len <= 4): marker is consumed before Invalid return.
        let slow = [marker, 1, 2, 3];
        let mut rem_slow = &slow[..];
        let mut ch = 0;
        assert_eq!(
            read_u32(&mut rem_slow, 1, 4, &mut ch),
            Err(ReadError::Invalid { found_raw })
        );
        assert_eq!(rem_slow, &slow[1..]);
        assert_eq!(ch, 4);

        // Fast path (len > 4): cursor remains at marker on Invalid return.
        let fast = [marker, 1, 2, 3, 4];
        let mut rem_fast = &fast[..];
        let mut ch = 0;
        assert_eq!(
            read_u32(&mut rem_fast, 1, 4, &mut ch),
            Err(ReadError::Invalid { found_raw })
        );
        assert_eq!(rem_fast, &fast[..]);
        assert_eq!(ch, 4);
    }
}

#[test]
fn reports_exact_shortfall_and_cursor_on_empty_and_truncated_inputs() {
    let mut rem = &[][..];
    let mut ch = 0;
    assert_eq!(
        read_u32(&mut rem, 1, 4, &mut ch),
        Err(ReadError::UnexpectedEnd { additional: 1 })
    );
    assert_eq!(ch, 4);

    // Truncated LE16 (marker 251 + 1 byte): len 2 <= 4 advances past marker.
    let t16 = [251u8, 0x11];
    let mut rem16 = &t16[..];
    assert_eq!(
        read_u32(&mut rem16, 0, 0, &mut ch),
        Err(ReadError::UnexpectedEnd { additional: 1 })
    );
    assert_eq!(rem16, &[0x11]);

    // Truncated LE32 (marker 252 + 2 bytes): len 3 <= 4 advances past marker.
    let t32 = [252u8, 0x11, 0x22];
    let mut rem32 = &t32[..];
    assert_eq!(
        read_u32(&mut rem32, 0, 0, &mut ch),
        Err(ReadError::UnexpectedEnd { additional: 2 })
    );
    assert_eq!(rem32, &[0x11, 0x22]);
}

#[test]
fn enforces_mode1_limit_and_overflow_without_wrapping() {
    let input = [7u8];
    // Overflow: u64::MAX - 3 + 4 overflows -> charged unchanged.
    let mut rem = &input[..];
    let mut ch = u64::MAX - 3;
    assert_eq!(read_u32(&mut rem, 1, u64::MAX, &mut ch), Err(ReadError::Limit));
    assert_eq!(ch, u64::MAX - 3);
    assert_eq!(rem, &input[..]);

    // Non-overflow limit exceeded: charged commits (+4) before returning Limit.
    let mut rem2 = &input[..];
    let mut ch2 = 10;
    assert_eq!(read_u32(&mut rem2, 1, 13, &mut ch2), Err(ReadError::Limit));
    assert_eq!(ch2, 14);
    assert_eq!(rem2, &input[..]);
}

#[test]
fn c_abi_probe_encodes_all_four_result_tags_correctly() {
    let mut out = [0u64; 7];

    // Ok -> tag 18.
    let ok_in = [252u8, 0x04, 0x03, 0x02, 0x01, 0x99];
    unsafe {
        node115_u32_reader_probe(out.as_mut_ptr(), ok_in.as_ptr(), ok_in.len(), 1, 10, 2);
    }
    assert_eq!(out, [18, 0x0102_0304, 0, 0, 5, 1, 6]);

    // UnexpectedEnd -> tag 0.
    let eof_in = [251u8];
    unsafe {
        node115_u32_reader_probe(out.as_mut_ptr(), eof_in.as_ptr(), eof_in.len(), 0, 0, 0);
    }
    assert_eq!(out, [0, 2, 0, 0, 1, 0, 0]);

    // Limit -> tag 2.
    unsafe {
        node115_u32_reader_probe(out.as_mut_ptr(), ok_in.as_ptr(), ok_in.len(), 1, 3, 0);
    }
    assert_eq!(out, [2, 0, 0, 0, 0, 6, 4]);

    // Invalid -> tag 3, expected=2, found=12 (marker 255, slow path advances 1).
    let inv_in = [255u8, 0xaa];
    unsafe {
        node115_u32_reader_probe(out.as_mut_ptr(), inv_in.as_ptr(), inv_in.len(), 1, 10, 0);
    }
    assert_eq!(out, [3, 0, 2, 12, 1, 1, 4]);
}
