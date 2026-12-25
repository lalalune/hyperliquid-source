use bincode_fork::*;

fn reader(slice: &[u8], limit: usize) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice },
        config: Configuration { limit: Some(limit) },
        bytes_read: 0,
    }
}

#[test]
fn only_tags_two_and_four_commit_to_the_tail() {
    for tag in 0..=6 {
        let mut wire = vec![0xa5; 20];
        wire.extend([251, tag, 0, 255]);
        let mut d = reader(&wire, 56);
        match decode_msg_step(&mut d) {
            Ok(MsgStep::Pending(p)) if !matches!(tag, 2 | 4) => {
                assert_eq!(
                    p,
                    MsgPrefix {
                        address: [0xa5; 20],
                        tag: tag.into()
                    }
                );
                assert_eq!((d.bytes_read, d.reader.slice), (24, &wire[23..]));
            }
            Err(DecodeError::InvalidIntegerType {
                expected: IntegerType::U64,
                found: IntegerType::Reserved,
            }) if matches!(tag, 2 | 4) => {
                assert_eq!(d.bytes_read, 56);
                assert!(d.reader.slice.is_empty());
            }
            other => panic!("{tag} {other:?}"),
        }
    }
}

#[test]
fn both_returns_preserve_suffix_and_outer_fields() {
    for (parent, len, charge) in [(0, 62, 213), (1, 65, 230)] {
        let mut wire = vec![0x77; 20];
        wire.extend([252, 2, 0, 0, 0, 251, 1, 0, 2, 3, 4, 5, 6, 7, 8, 255]);
        let start = wire.len();
        wire.resize(start + len, 0);
        wire[start + 23] = parent;
        wire.extend([254, 99]);
        let mut d = reader(&wire, charge);
        let MsgStep::TagTwo {
            address,
            tail,
            header,
        } = decode_msg_step(&mut d).unwrap()
        else {
            panic!()
        };
        assert_eq!(address, [0x77; 20]);
        assert_eq!(
            tail,
            CertificateTail {
                first: [1, 2, 3, 4],
                second: [5, 6, 7, 8],
                trailing: 255
            }
        );
        assert_eq!(header.parent.timed.is_some(), parent == 1);
        assert_eq!(
            (d.bytes_read, d.reader.slice),
            (charge, &wire[start + len..])
        );
        let mut d = reader(&wire, charge - 1);
        assert!(matches!(
            decode_msg_step(&mut d),
            Err(DecodeError::LimitExceeded)
        ));
        assert_eq!(
            (d.bytes_read, d.reader.slice),
            (charge, &wire[start + len - 1..])
        );
    }
}

#[test]
fn first_failure_stops_at_each_handoff() {
    let mut wire = [0; 95];
    wire[20] = 2;
    wire[53] = 1;
    wire[94] = 2;
    for (limit, attempt, used) in [(55, 56, 21), (87, 88, 25), (88, 89, 29), (89, 109, 30)] {
        let mut d = reader(&wire, limit);
        assert!(matches!(
            decode_msg_step(&mut d),
            Err(DecodeError::LimitExceeded)
        ));
        assert_eq!((d.bytes_read, d.reader.slice), (attempt, &wire[used..]));
    }
    for n in 21..95 {
        let mut d = reader(&wire[..n], 230);
        let (used, missing) = match n {
            30..=49 => (30, 50 - n),
            60..=91 => (60, 92 - n),
            _ => (n, 1),
        };
        assert!(
            matches!(
                decode_msg_step(&mut d),
                Err(DecodeError::UnexpectedEnd { additional }) if additional == missing
            ),
            "{n}"
        );
        assert_eq!(d.reader.slice, &wire[used..n]);
    }
    let mut d = reader(&wire, 230);
    assert!(matches!(
        decode_msg_step(&mut d),
        Err(DecodeError::UnexpectedVariant { found: 2, .. })
    ));
    assert!(d.reader.slice.is_empty());
}

#[test]
fn tag_four_one_row_reservation_and_return() {
    let mut wire = vec![0xff; 20];
    wire.extend([252, 4, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    wire.extend([0xa5; 20]);
    wire.extend([10, 11, 12, 13, 14, 15, 16, 17]);
    wire.extend([0x55; 32]);
    wire.extend([251, 1, 0]);
    let row = wire.len();
    wire.extend([0x42; 20]);
    wire.extend([18, 19, 20, 21, 22, 23, 24, 25, 26, 255]);
    // 213 + size_of::<CertificateRow>() is needed before decoding the row.
    for limit in [298, 308] {
        let mut d = reader(&wire, limit);
        assert!(matches!(
            decode_msg_step(&mut d),
            Err(DecodeError::LimitExceeded)
        ));
        assert_eq!((d.bytes_read, d.reader.slice), (309, &wire[row..]));
    }
    let mut d = reader(&wire, 309);
    let MsgStep::TagFour {
        address,
        tail,
        body,
    } = decode_msg_step(&mut d).unwrap()
    else {
        panic!()
    };
    assert_eq!(address, [0xff; 20]);
    assert_eq!(
        tail,
        CertificateTail {
            first: [1, 2, 3, 4],
            second: [5, 6, 7, 8],
            trailing: 9
        }
    );
    assert_eq!(body.address, [0xa5; 20]);
    assert_eq!(body.words, [10, 11, 12]);
    assert_eq!(body.qc.words, [13, 14, 15, 16, 17]);
    assert_eq!(body.qc.bytes, [0x55; 32]);
    let CertificateMap::Small(rows) = body.qc.certificate else {
        panic!()
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0],
        (
            [0x42; 20],
            CertificateTail {
                first: [18, 19, 20, 21],
                second: [22, 23, 24, 25],
                trailing: 26
            }
        )
    );
    assert_eq!((d.bytes_read, d.reader.slice), (298, &wire[row + 29..]));
}

#[test]
fn tag_four_truncations_through_first_row() {
    let mut wire = [0; 120];
    wire[20] = 4;
    wire[90] = 1;
    for n in 21..120 {
        let (used, need, charge) = match n {
            21..=28 => (n, 1, if n < 25 { 56 } else { 88 }),
            29 => (29, 1, 89),
            30..=49 => (30, 50 - n, 109),
            50..=57 => (n, 1, 117 + 8 * (n - 50)),
            58..=89 => (58, 90 - n, 205),
            90 => (90, 1, 213),
            91..=110 => (91, 111 - n, 233),
            111..=118 => (n, 1, if n < 115 { 265 } else { 297 }),
            _ => (119, 1, 298),
        };
        let mut d = reader(&wire[..n], 309);
        assert!(
            matches!(decode_msg_step(&mut d),Err(DecodeError::UnexpectedEnd{additional}) if additional==need),
            "{n}"
        );
        assert_eq!(
            (d.bytes_read, d.reader.slice),
            (charge, &wire[used..n]),
            "{n}"
        );
    }
}
