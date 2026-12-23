use bincode_fork::*;

fn reader(slice: &[u8], limit: usize) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice },
        config: Configuration { limit: Some(limit) },
        bytes_read: 0,
    }
}

#[test]
fn dispatch_bounds_after_varint_expansion() {
    let address = core::array::from_fn(|i| i as u8);
    for tag in (0..=250u32).chain([251, 65535, 65536, u32::MAX]) {
        let mut forms = vec![vec![252]];
        forms[0].extend(tag.to_le_bytes());
        if tag <= 65535 {
            forms.push(vec![251, tag as u8, (tag >> 8) as u8]);
        }
        if tag <= 250 {
            forms.push(vec![tag as u8]);
        }
        for form in forms {
            for suffix in [&[][..], &[255; 5]] {
                let wire = [&address[..], &form, suffix].concat();
                let mut d = reader(&wire, 24);
                match decode_msg_prefix(&mut d) {
                    Ok(p) if tag <= 6 => assert_eq!(p, MsgPrefix { address, tag }),
                    Err(DecodeError::UnexpectedVariant {
                        type_name: "Msg",
                        allowed: &AllowedEnumVariants::Range { min: 0, max: 6 },
                        found,
                    }) if tag > 6 => assert_eq!(found, tag),
                    other => panic!("{tag} {other:?}"),
                }
                assert_eq!((d.bytes_read, d.reader.slice), (24, suffix));
            }
        }
    }
}

#[test]
fn prefix_charge_and_short_reads() {
    let mut wire = [0; 25];
    wire[20] = 252;
    for n in 0..25 {
        let mut d = reader(&wire[..n], 24);
        let (charge, used, missing) = match n {
            0..=19 => (20, 0, 20 - n),
            20 => (24, 20, 1),
            _ => (24, 21, 25 - n),
        };
        assert!(
            matches!(decode_msg_prefix(&mut d), Err(DecodeError::UnexpectedEnd { additional }) if additional == missing)
        );
        assert_eq!((d.bytes_read, d.reader.slice), (charge, &wire[used..n]));
    }
    for limit in 0..24 {
        let mut d = reader(&wire, limit);
        assert!(matches!(
            decode_msg_prefix(&mut d),
            Err(DecodeError::LimitExceeded)
        ));
        let (charge, used) = if limit < 20 { (20, 0) } else { (24, 20) };
        assert_eq!((d.bytes_read, d.reader.slice), (charge, &wire[used..]));
    }
}

#[test]
fn invalid_marker_consumed_only_on_slow_path() {
    for marker in 253..=255 {
        let mut wire = [0; 25];
        wire[20] = marker;
        for n in 21..=25 {
            let mut d = reader(&wire[..n], 24);
            let Err(DecodeError::InvalidIntegerType {
                expected: IntegerType::U32,
                found,
            }) = decode_msg_prefix(&mut d)
            else {
                panic!()
            };
            assert_eq!(found as u8, [3, 4, 12][usize::from(marker - 253)]);
            assert_eq!(d.reader.slice.len(), n - if n == 25 { 20 } else { 21 });
            assert_eq!(d.bytes_read, 24);
        }
    }
}
