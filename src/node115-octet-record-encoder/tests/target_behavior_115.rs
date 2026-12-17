//! Node #115 target-grounded and adversarial tests for `node115-octet-record-encoder`
//! (`0x5967f70..0x596809e` and `0x59681d0..0x5968332`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_octet_record_encoder::{Record, SizeBoundary, count, write};

#[test]
fn writes_eight_minimal_varints_and_unnormalized_raw_trailer() {
    for trailer in [0x00u8, 0x01, 0x02, 0x7f, 0xff] {
        let record = Record {
            words: [
                0,
                250,
                251,
                65_535,
                65_536,
                u32::MAX as u64,
                (u32::MAX as u64) + 1,
                u64::MAX,
            ],
            trailer,
        };
        let mut buf = vec![0xaa];
        write(&record, &mut buf).expect("write");

        let mut expected = vec![0xaa];
        expected.push(0);
        expected.push(250);
        expected.extend_from_slice(&[251, 251, 0]);
        expected.extend_from_slice(&[251, 0xff, 0xff]);
        expected.extend_from_slice(&[252, 0, 0, 1, 0]);
        expected.extend_from_slice(&[252, 0xff, 0xff, 0xff, 0xff]);
        expected.extend_from_slice(&[253, 0, 0, 0, 0, 1, 0, 0, 0]);
        expected.extend_from_slice(&[253, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        expected.push(trailer);

        assert_eq!(buf, expected);

        let mut counter = 5u64;
        count(&record, &mut counter).expect("count");
        assert_eq!(counter - 5, (expected.len() - 1) as u64);
    }
}

#[test]
fn count_reports_every_field_and_trailer_overflow_boundary() {
    let all_inline = Record {
        words: [0, 1, 2, 3, 4, 5, 6, 7],
        trailer: 0x42,
    };
    // Exact fit: 8 inline words + 1 trailer = 9 bytes.
    let mut exact = u64::MAX - 9;
    assert_eq!(count(&all_inline, &mut exact), Ok(()));
    assert_eq!(exact, u64::MAX);

    // Trailer overflow when 8 words land exactly on u64::MAX.
    let mut trailer_ov = u64::MAX - 8;
    assert_eq!(count(&all_inline, &mut trailer_ov), Err(SizeBoundary::Trailer));
    assert_eq!(trailer_ov, u64::MAX);

    // Overflow at each field index 0..8.
    for idx in 0..8usize {
        let mut c = u64::MAX - idx as u64;
        assert_eq!(count(&all_inline, &mut c), Err(SizeBoundary::Field(idx)));
        assert_eq!(c, u64::MAX);
    }
}

#[test]
fn count_preserves_partial_marker_commit_on_multibyte_field_overflow() {
    let record = Record {
        words: [0, 0, 0, 0, 0, 0, 0, u64::MAX], // 7 * 1 + 9 + 1 = 17
        trailer: 0,
    };
    // After 7 inline fields (+7), counter = u64::MAX - 8.
    // Field 7 marker (+1 -> u64::MAX - 7) commits, then payload (+8) overflows.
    let mut c = u64::MAX - 15;
    assert_eq!(count(&record, &mut c), Err(SizeBoundary::Field(7)));
    assert_eq!(c, u64::MAX - 7);
}
