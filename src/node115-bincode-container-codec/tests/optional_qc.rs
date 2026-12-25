use bincode_fork::*;

fn reader(slice: &[u8], limit: Option<usize>) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice },
        config: Configuration { limit },
        bytes_read: 0,
    }
}

#[test]
fn every_tag_is_one_byte() {
    for tag in 0..=255 {
        let wire = [tag, 0xaa, 0xbb];
        let mut d = reader(&wire, Some(1));
        match (tag, decode_optional_qc(&mut d)) {
            (0, Ok(None)) => (),
            (1, Err(DecodeError::LimitExceeded)) => (),
            (
                2..,
                Err(DecodeError::UnexpectedVariant {
                    type_name: "core::option::Option<node::consensus::types::Qc>",
                    allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
                    found,
                }),
            ) => assert_eq!(found, u32::from(tag)),
            other => panic!("{other:?}"),
        }
        assert_eq!(d.reader.slice, &wire[1..]);
        assert_eq!(d.bytes_read, if tag == 1 { 9 } else { 1 });
    }
}

#[test]
fn charge_precedes_tag_access() {
    for wire in [&[][..], &[0][..], &[255][..]] {
        for initial in [0, usize::MAX] {
            let mut d = reader(wire, Some(initial));
            d.bytes_read = initial;
            assert!(matches!(
                decode_optional_qc(&mut d),
                Err(DecodeError::LimitExceeded)
            ));
            assert_eq!(d.bytes_read, initial.saturating_add(1));
            assert_eq!(d.reader.slice, wire);
        }
    }
    let mut d = reader(&[], Some(1));
    assert!(matches!(
        decode_optional_qc(&mut d),
        Err(DecodeError::UnexpectedEnd { additional: 1 })
    ));
    assert_eq!(d.bytes_read, 1);
}

#[test]
fn nested_cuts_preserve_error_and_cursor() {
    let mut wire = vec![1, 1, 2, 3, 4, 5];
    wire.extend([0xab; 32]);
    wire.extend([0, 255]);
    for end in 1..=40 {
        let mut d = reader(&wire[..end], Some(81));
        let result = decode_optional_qc(&mut d);
        let (used, charge, missing) = match end {
            1..=5 => (end, 1 + 8 * end, 1),
            6..=37 => (6, 73, 38 - end),
            38 => (38, 81, 1),
            _ => (39, 81, 0),
        };
        if missing != 0 {
            assert!(
                matches!(result, Err(DecodeError::UnexpectedEnd { additional }) if additional == missing)
            );
        } else {
            let qc = result.unwrap().unwrap();
            assert_eq!(qc.words, [1, 2, 3, 4, 5]);
            assert_eq!(qc.bytes, [0xab; 32]);
            assert!(matches!(qc.certificate, CertificateMap::Small(q) if q.is_empty()));
        }
        assert_eq!(d.reader.slice, &wire[used..end]);
        assert_eq!(d.bytes_read, charge);
    }
}
