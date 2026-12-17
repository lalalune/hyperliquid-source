//! Node #115 boundary and adversarial tests for `node115-u64-reader-state`
//! (`0x5821250` / `0x58225c0`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_u64_reader_state::{Error, Reader};

#[test]
fn decodes_all_width_classes_and_nonminimal_forms() {
    let cases: &[(&[u8], u64, usize)] = &[
        (&[0, 0xaa], 0, 1),
        (&[250], 250, 1),
        (&[251, 0, 0, 0xbb], 0, 3),
        (&[251, 0xff, 0xff], u16::MAX as u64, 3),
        (&[252, 0x78, 0x56, 0x34, 0x12, 0xcc], 0x1234_5678, 5),
        (&[253, 8, 7, 6, 5, 4, 3, 2, 1, 0xdd], 0x0102_0304_0506_0708, 9),
        (&[253, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], u64::MAX, 9),
    ];
    for &(input, expected, consumed) in cases {
        let mut r = Reader::new(input, Some(100), 12);
        assert_eq!(r.read_u64(), Ok(expected));
        assert_eq!(r.remaining(), &input[consumed..]);
        assert_eq!(r.charged(), 20);
    }
}

#[test]
fn fast_vs_slow_invalid_markers_and_truncation_preserve_exact_native_state() {
    // Slow path (len <= 8): consumes marker, reports expected_raw = 3.
    for (marker, found_raw) in [(254u8, 4u8), (255u8, 12u8)] {
        let slow = [marker; 8];
        let mut rs = Reader::new(&slow, Some(16), 0);
        assert_eq!(
            rs.read_u64(),
            Err(Error::Invalid {
                expected_raw: 3,
                found_raw,
            })
        );
        assert_eq!(rs.remaining().len(), 7);
        assert_eq!(rs.charged(), 8);

        // Fast path (len > 8): keeps marker unconsumed, reports expected_raw = 2.
        let fast = [marker; 9];
        let mut rf = Reader::new(&fast, Some(16), 0);
        assert_eq!(
            rf.read_u64(),
            Err(Error::Invalid {
                expected_raw: 2,
                found_raw,
            })
        );
        assert_eq!(rf.remaining().len(), 9);
        assert_eq!(rf.charged(), 8);
    }

    // Truncated LE64 (marker 253 + 4 bytes => needs 4 more; len 5 <= 8 advances 1 byte).
    let trunc = [253u8, 1, 2, 3, 4];
    let mut rt = Reader::new(&trunc, None, 5);
    assert_eq!(rt.read_u64(), Err(Error::UnexpectedEnd { additional: 4 }));
    assert_eq!(rt.remaining(), &[1, 2, 3, 4]);
    assert_eq!(rt.charged(), 5);
}

#[test]
fn limit_commits_nonoverflow_charge_and_rejects_u64_max_overflow_without_wrapping() {
    let mut r_ov = Reader::new(&[1], Some(u64::MAX), u64::MAX - 7);
    assert_eq!(r_ov.read_u64(), Err(Error::Limit));
    assert_eq!(r_ov.charged(), u64::MAX - 7);
    assert_eq!(r_ov.remaining(), &[1]);

    let mut r_lim = Reader::new(&[1], Some(15), 8);
    assert_eq!(r_lim.read_u64(), Err(Error::Limit));
    assert_eq!(r_lim.charged(), 16);
    assert_eq!(r_lim.remaining(), &[1]);
}
