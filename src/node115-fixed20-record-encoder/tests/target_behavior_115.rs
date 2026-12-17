//! Node #115 target-grounded and adversarial tests for `node115-fixed20-record-encoder`
//! (`0x5967d90..0x5967e75` and `0x5967e80..0x5967f61`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_fixed20_record_encoder::{Record, SizeBoundary, count, write};

fn sample_prefix() -> [u8; 20] {
    let mut p = [0u8; 20];
    for (i, b) in p.iter_mut().enumerate() {
        *b = (0xa0 + i as u8) ^ 0x55;
    }
    p
}

#[test]
fn wire_order_and_count_match_across_all_varint_boundaries() {
    let word_sets: &[[u64; 4]] = &[
        [0, 1, 250, 250],
        [251, 65_535, 65_536, u32::MAX as u64],
        [(u32::MAX as u64) + 1, u64::MAX, 0, 251],
        [250, 251, 65_535, 65_536],
    ];
    for &words in word_sets {
        let record = Record {
            prefix: sample_prefix(),
            words,
        };
        let mut buf = vec![0xfe, 0xed];
        write(&record, &mut buf).expect("write should succeed");
        assert_eq!(&buf[..2], &[0xfe, 0xed]);
        assert_eq!(&buf[2..22], &record.prefix);

        let mut counter = 17u64;
        count(&record, &mut counter).expect("count should succeed");
        assert_eq!(counter - 17, (buf.len() - 2) as u64);
    }
}

#[test]
fn exact_byte_encoding_for_all_four_width_classes() {
    let record = Record {
        prefix: [0x11; 20],
        words: [250, 251, 65_536, 0x0102_0304_0506_0708],
    };
    let mut buf = Vec::with_capacity(20 + 1 + 3 + 5 + 9);
    write(&record, &mut buf).expect("write");

    let mut expected = vec![0x11; 20];
    expected.push(250);
    expected.extend_from_slice(&[251, 251, 0]);
    expected.extend_from_slice(&[252, 0, 0, 1, 0]);
    expected.extend_from_slice(&[253, 8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(buf, expected);

    let mut total = 0u64;
    count(&record, &mut total).expect("count");
    assert_eq!(total, expected.len() as u64);
}

#[test]
fn count_prefix_overflow_does_not_mutate_counter() {
    let record = Record {
        prefix: [0u8; 20],
        words: [0, 0, 0, 0],
    };
    let mut counter = u64::MAX - 19;
    assert_eq!(count(&record, &mut counter), Err(SizeBoundary::Prefix));
    assert_eq!(counter, u64::MAX - 19);
}

#[test]
fn count_commits_prefix_before_field_overflow_and_reports_exact_field_index() {
    let record = Record {
        prefix: [0u8; 20],
        words: [1, 251, 65_536, u64::MAX], // widths: 1, 3, 5, 9
    };

    // Prefix commits (+20 -> u64::MAX), then Field(0) overflows.
    let mut c0 = u64::MAX - 20;
    assert_eq!(count(&record, &mut c0), Err(SizeBoundary::Field(0)));
    assert_eq!(c0, u64::MAX);

    // Prefix (+20) + Field 0 (+1) = u64::MAX - 1; Field 1 marker (+1 -> u64::MAX) commits,
    // then Field 1 payload (+2) overflows.
    let mut c1 = u64::MAX - 22;
    assert_eq!(count(&record, &mut c1), Err(SizeBoundary::Field(1)));
    assert_eq!(c1, u64::MAX);

    // Prefix (+20) + Field 0 (+1) + Field 1 (+3) = +24; leave 4 bytes before MAX ->
    // Field 2 marker (+1) commits, payload (+4) overflows -> counter ends at u64::MAX - 3.
    let mut c2 = u64::MAX - 28;
    assert_eq!(count(&record, &mut c2), Err(SizeBoundary::Field(2)));
    assert_eq!(c2, u64::MAX - 3);

    // Total size is 20 + 1 + 3 + 5 + 9 = 38; exact fit at u64::MAX - 38 succeeds.
    let mut exact = u64::MAX - 38;
    assert_eq!(count(&record, &mut exact), Ok(()));
    assert_eq!(exact, u64::MAX);

    // 1 byte short fails at Field(3) with marker (+1) committed.
    let mut short = u64::MAX - 37;
    assert_eq!(count(&record, &mut short), Err(SizeBoundary::Field(3)));
    assert_eq!(short, u64::MAX - 7);
}
