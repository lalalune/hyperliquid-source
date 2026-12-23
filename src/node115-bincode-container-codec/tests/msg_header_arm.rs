use bincode_fork::*;

fn reader(slice: &[u8], limit: usize) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice },
        config: Configuration { limit: Some(limit) },
        bytes_read: 0,
    }
}

#[test]
fn only_tag_two_commits_to_the_header() {
    for tag in 0..=6 {
        let mut wire = vec![0xa5; 20];
        wire.extend([251, tag, 0, 255]);
        let mut d = reader(&wire, 56);
        match decode_msg_step(&mut d) {
            Ok(MsgStep::Pending(p)) if tag != 2 => {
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
            }) if tag == 2 => {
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
