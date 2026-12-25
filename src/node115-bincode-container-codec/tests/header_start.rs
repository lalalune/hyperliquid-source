use bincode_fork::*;

fn reader(wire: &[u8], limit: usize) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice: wire },
        config: Configuration { limit: Some(limit) },
        bytes_read: 0,
    }
}

#[test]
fn nonminimal_widths_all_cuts_and_budgets() {
    let mut wire = vec![0; 20];
    wire.push(1);
    wire.extend([7; 32]);
    wire.extend([253, 1, 0, 0, 0, 0, 0, 0, 0]); // -1 second
    wire.push(252);
    wire.extend(1_999_999_999u32.to_le_bytes());
    wire.extend([251, 1, 0, 99]);
    for end in 53..=71 {
        for limit in 60..=77 {
            let mut d = reader(&wire[..end], limit);
            let result = decode_header_start(&mut d);
            // Charge precedes marker. A short payload leaves its bytes unread.
            let (charge, cursor, need) = match (limit, end) {
                (60..=67, _) => (68, 53, None),
                (_, 53) => (68, 53, Some(1)),
                (_, 54..=61) => (68, 54, Some(62 - end)),
                (68..=71, _) => (72, 62, None),
                (_, 62) => (72, 62, Some(1)),
                (_, 63..=66) => (72, 63, Some(67 - end)),
                (72..=75, _) => (76, 67, None),
                (_, 67) => (76, 67, Some(1)),
                (_, 68..=69) => (76, 68, Some(70 - end)),
                _ => (76, 70, Some(0)),
            };
            assert_eq!(d.bytes_read, charge);
            assert_eq!(d.reader.slice, &wire[cursor..end]);
            match (result, need) {
                (Err(DecodeError::LimitExceeded), None) => {}
                (Err(DecodeError::UnexpectedEnd { additional }), Some(n)) if n > 0 => {
                    assert_eq!(additional, n)
                }
                (Ok(h), Some(0)) => {
                    assert_eq!(h.prefix.words, [[7; 32]]);
                    assert_eq!(
                        (h.seconds, h.nanoseconds, h.parent_tag),
                        (-1, 1_999_999_999, 1)
                    );
                }
                other => panic!("{limit} {end} {other:?}"),
            }
        }
    }
}

#[test]
fn signed_error_width_and_cursor() {
    for (marker, found_code) in [(254, 10), (255, 12)] {
        let mut wire = [0; 30];
        wire[21] = marker;
        for end in 22..=30 {
            let mut d = reader(&wire[..end], 36);
            let Err(DecodeError::InvalidIntegerType { expected, found }) =
                decode_header_start(&mut d)
            else {
                panic!()
            };
            assert_eq!(found as u8, found_code);
            assert_eq!(expected as u8, if end == 30 { 8 } else { 9 });
            assert_eq!(d.bytes_read, 36);
            assert_eq!(d.reader.slice.len(), end - if end == 30 { 21 } else { 22 });
        }
    }
}

#[test]
fn calendar_and_fraction_precede_parent() {
    for (secs, ns, valid) in [
        (i64::MIN, 0u32, false),
        (-8_334_601_228_801, 0, false),
        (-8_334_601_228_800, 0, true),
        (8_210_266_876_799, 999_999_999, true),
        (8_210_266_876_800, 0, false),
        (i64::MAX, 0, false),
        (-61, 1_000_000_000, true),
        (-60, 1_000_000_000, false),
        (59, 2_000_000_000, false),
        (0, 999_999_999, true),
    ] {
        let mut wire = vec![0; 21];
        wire.push(253);
        wire.extend(((secs << 1) ^ (secs >> 63)).to_le_bytes());
        wire.push(252);
        wire.extend(ns.to_le_bytes());
        wire.push(0);
        let mut d = reader(&wire, if valid { 44 } else { 40 });
        if valid {
            let h = decode_header_start(&mut d).unwrap();
            assert_eq!((h.seconds, h.nanoseconds, h.parent_tag), (secs, ns, 0));
            assert!(d.reader.slice.is_empty());
            assert_eq!(d.bytes_read, 44);
        } else {
            let Err(DecodeError::OtherString(msg)) = decode_header_start(&mut d) else {
                panic!()
            };
            assert_eq!(msg, format!("invalid time secs={secs} nsecs={ns}"));
            assert_eq!(d.reader.slice, &[0]);
            assert_eq!(d.bytes_read, 40);
        }
    }
}

#[test]
fn parent_error_preserves_found_and_suffix() {
    let mut wire = vec![0; 23];
    wire.extend([252, 255, 255, 255, 255, 42]);
    let mut d = reader(&wire, 44);
    assert!(matches!(
        decode_header_start(&mut d),
        Err(DecodeError::UnexpectedVariant {
            type_name: "BlockParent",
            allowed: AllowedEnumVariants::Range { min: 0, max: 1 },
            found: u32::MAX
        })
    ));
    assert_eq!(d.reader.slice, &[42]);
    assert_eq!(d.bytes_read, 44);
}
