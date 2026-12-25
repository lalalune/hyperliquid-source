use bincode_fork::*;

fn reader(slice: &[u8], limit: usize) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice },
        config: Configuration { limit: Some(limit) },
        bytes_read: 0,
    }
}

#[test]
fn certificate_boundaries() {
    // Empty header vector and zero time. Header charges 44 before the first word.
    for tag in [0, 1] {
        let mut wire = vec![0; 23];
        wire.push(tag);
        if tag == 1 {
            wire.extend([251, 4, 0]);
        }
        wire.extend([250, 251, 2, 1, 252, 1, 2, 3, 4, 253]);
        wire.extend([255; 8]);
        wire.push(0);
        wire.extend(0..32);
        wire.extend([254, 99]);
        for end in 24..=wire.len() {
            for limit in 44..=125 {
                let mut d = reader(&wire[..end], limit);
                let result = decode_parent_prefix(&mut d);
                // (wire width, charge) in target call order. A consumed marker
                // survives payload truncation, fixed bytes are all or nothing.
                let mut cursor = 24;
                let mut charged = 44;
                let mut error = None;
                for width in [3, 1, 3, 5, 9, 1, 32].into_iter().skip(1 - tag as usize) {
                    charged += if width == 32 { 32 } else { 8 };
                    if charged > limit {
                        error = Some(0);
                        break;
                    }
                    if end < cursor + width {
                        error = Some(if end == cursor && width != 32 {
                            1
                        } else {
                            cursor + width - end
                        });
                        cursor += usize::from(end > cursor && width != 32);
                        break;
                    }
                    cursor += width;
                }
                match (result, error) {
                    (Err(DecodeError::LimitExceeded), Some(0)) => {}
                    (Err(DecodeError::UnexpectedEnd { additional }), Some(n)) if n > 0 => {
                        assert_eq!(additional, n)
                    }
                    (Ok(p), None) => {
                        assert_eq!(p.timeout_word, (tag == 1).then_some(4));
                        assert_eq!(p.certificate_words, [250, 258, 0x04030201, u64::MAX, 0]);
                        assert_eq!(p.certificate_bytes, core::array::from_fn(|i| i as u8));
                    }
                    pair => panic!("{pair:?}"),
                }
                assert_eq!(d.bytes_read, charged);
                assert_eq!(d.reader.slice, &wire[cursor..end]);
            }
        }
    }
}

#[test]
fn rejected_marker_in_every_word() {
    for tag in [0, 1] {
        for index in 0..5 + tag as usize {
            for marker in [254, 255] {
                for remaining in 1..=9 {
                    let mut wire = vec![0; 24 + index];
                    wire[23] = tag;
                    wire.extend([marker; 9].iter().take(remaining));
                    let mut d = reader(&wire, 200);
                    let Err(DecodeError::InvalidIntegerType { expected, found }) =
                        decode_parent_prefix(&mut d)
                    else {
                        panic!()
                    };
                    assert_eq!(expected as u8, if remaining == 9 { 2 } else { 3 });
                    assert_eq!(found as u8, if marker == 254 { 4 } else { 12 });
                    assert_eq!(d.reader.slice.len(), remaining - usize::from(remaining < 9));
                    assert_eq!(d.bytes_read, 52 + 8 * index);
                }
            }
        }
    }
}
