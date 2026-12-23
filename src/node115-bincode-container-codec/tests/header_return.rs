use bincode_fork::*;

fn reader(slice: &[u8], limit: usize) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice },
        config: Configuration { limit: Some(limit) },
        bytes_read: 0,
    }
}

fn timeout() -> Vec<u8> {
    let mut wire = vec![0; 64];
    wire[23] = 1;
    wire
}

#[test]
fn direct_skips_even_a_valid_tag() {
    for next in 0..=255 {
        let mut wire = [0; 63];
        wire[62] = next;
        let mut d = reader(&wire, 124);
        let h = decode_header_2cdc130(&mut d).unwrap();
        assert!(h.parent.timed.is_none() && h.timeout_qc.is_none());
        assert_eq!(d.bytes_read, 124);
        assert_eq!(d.reader.slice, &[next]);
    }
}

#[test]
fn timeout_requires_tag_after_empty_rows() {
    let mut wire = timeout();
    for tag in [None, Some(0), Some(1), Some(251), Some(255)] {
        wire.truncate(64);
        wire.extend(tag);
        for limit in [140, 141] {
            let mut d = reader(&wire, limit);
            let result = decode_header_2cdc130(&mut d);
            if limit == 140 {
                assert!(matches!(result, Err(DecodeError::LimitExceeded)));
                assert_eq!(d.reader.slice, &wire[64..]);
                assert_eq!(d.bytes_read, 141);
                continue;
            }
            match (tag, result) {
                (None, Err(DecodeError::UnexpectedEnd { additional: 1 })) => (),
                (Some(0), Ok(h)) => assert!(h.parent.timed.is_some() && h.timeout_qc.is_none()),
                (Some(1), Err(DecodeError::LimitExceeded)) => (),
                (Some(v), Err(DecodeError::UnexpectedVariant { found, .. })) if v > 1 => {
                    assert_eq!(found, u32::from(v))
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(d.bytes_read, if tag == Some(1) { 149 } else { 141 });
            assert!(d.reader.slice.is_empty());
        }
    }
}

#[test]
fn timeout_and_nested_map_have_independent_reservations() {
    let mut wire = timeout();
    wire[63] = 1;
    wire.extend([7; 20]);
    wire.extend([4; 10]);
    wire.extend([1, 251, 8, 0, 2, 3, 4, 5]);
    wire.extend([9; 32]);
    wire.extend([251, 1, 0]);
    wire.extend([7; 20]);
    wire.extend([5; 9]);
    wire.push(255);
    // 140 + 93 + 1 + 80 + 96 at the nested reservation.
    for limit in [409, 410] {
        let mut d = reader(&wire, limit);
        let result = decode_header_2cdc130(&mut d);
        if limit == 409 {
            assert!(matches!(result, Err(DecodeError::LimitExceeded)));
            assert_eq!(d.bytes_read, 410);
            assert_eq!(d.reader.slice, &wire[137..]);
        } else {
            let h = result.unwrap();
            let Some(CertificateMap::Small(t)) = h.parent.timed else {
                panic!()
            };
            let qc = h.timeout_qc.unwrap();
            assert_eq!(qc.words, [8, 2, 3, 4, 5]);
            assert_eq!(qc.bytes, [9; 32]);
            let CertificateMap::Small(q) = qc.certificate else {
                panic!()
            };
            assert_eq!(q[0].0, t[0].0);
            assert_eq!((t[0].1.tail.trailing, q[0].1.trailing), (4, 5));
            assert_eq!(d.bytes_read, 399);
            assert_eq!(d.reader.slice, &[255]);
        }
    }
}
