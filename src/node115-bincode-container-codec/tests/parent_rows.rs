use bincode_fork::*;

fn decoder(slice: &[u8], limit: Option<usize>) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice },
        config: Configuration { limit },
        bytes_read: 0,
    }
}

fn header() -> Vec<u8> {
    // Empty initial vector, zero clock, direct parent, five zero words and 32 bytes.
    vec![0; 61]
}

#[test]
fn two_rows_every_cut_and_reservation_boundary() {
    let mut wire = header();
    wire.extend([251, 2, 0]);
    for trailing in [254, 255] {
        wire.extend([42; 20]);
        wire.extend(1..=8);
        wire.push(trailing);
    }
    wire.push(99);
    for end in 64..=123 {
        for limit in [Some(315), Some(316), None] {
            let mut d = decoder(&wire[..end], limit);
            let result = decode_parent_rows(&mut d);
            let (cursor, charge) = if limit == Some(315) {
                assert!(matches!(result, Err(DecodeError::LimitExceeded)));
                (64, 316)
            } else if end < 122 {
                let row = (end - 64) / 29;
                let start = 64 + 29 * row;
                let (additional, cursor, charge) = match end - start {
                    n @ 0..=19 => (20 - n, start, 20),
                    20..=23 => (1, end, 52),
                    24..=27 => (1, end, 84),
                    _ => (1, end, 85),
                };
                assert!(
                    matches!(result, Err(DecodeError::UnexpectedEnd { additional: a }) if a == additional)
                );
                (cursor, 124 + (1 - row) * 96 + row * 85 + charge)
            } else {
                let (_, rows) = result.unwrap();
                assert_eq!(rows.len(), 2);
                for (i, row) in rows.iter().enumerate() {
                    assert_eq!(row.address, [42; 20]);
                    assert_eq!(row.tail.first, [1, 2, 3, 4]);
                    assert_eq!(row.tail.second, [5, 6, 7, 8]);
                    assert_eq!(row.tail.trailing, 254 + i as u8);
                }
                (122, 294)
            };
            assert_eq!(d.reader.slice, &wire[cursor..end]);
            assert_eq!(d.bytes_read, if limit.is_some() { charge } else { 0 });
        }
    }
}

#[test]
fn length_multiply_add_and_limit_are_distinct() {
    for (n, charge) in [
        (u64::MAX, 124),
        (u64::MAX / 96, 124),
        (10923, 124 + 10923 * 96),
    ] {
        let mut wire = header();
        wire.push(253);
        wire.extend(n.to_le_bytes());
        wire.push(77);
        let mut d = decoder(&wire, Some(1 << 20));
        assert!(matches!(
            decode_parent_rows(&mut d),
            Err(DecodeError::LimitExceeded)
        ));
        assert_eq!(d.bytes_read, charge);
        assert_eq!(d.reader.slice, &[77]);
    }
}

#[test]
fn errors_preserve_group_reservation() {
    for position in 0..8 {
        for n in [1, 8, 9] {
            let mut wire = header();
            wire.push(1);
            wire.extend([0; 20]);
            wire.resize(82 + position, 1);
            wire.resize(wire.len() + n, 254);
            let mut d = decoder(&wire, Some(220));
            let Err(DecodeError::InvalidIntegerType { expected, found }) =
                decode_parent_rows(&mut d)
            else {
                panic!()
            };
            assert_eq!(expected as u8, if n == 9 { 2 } else { 3 });
            assert_eq!(found as u8, 4);
            assert_eq!(d.reader.slice.len(), n - usize::from(n < 9));
            assert_eq!(d.bytes_read, if position < 4 { 176 } else { 208 });
        }
    }
}

#[test]
fn zero_and_nonminimal_rows_in_timeout() {
    for count in [0, 1] {
        let mut wire = header();
        wire[23] = 1;
        wire.extend([0, count]);
        if count == 1 {
            wire.extend([7; 20]);
            for word in 0..8u64 {
                wire.push(253);
                wire.extend((u64::MAX - word).to_le_bytes());
            }
            wire.push(201);
        }
        wire.push(251);
        let mut d = decoder(&wire, Some(228));
        let (prefix, rows) = decode_parent_rows(&mut d).unwrap();
        assert_eq!(prefix.timeout_word, Some(0));
        assert_eq!(rows.len(), count as usize);
        if count == 1 {
            assert_eq!(rows[0].tail.second[3], u64::MAX - 7);
            assert_eq!(rows[0].tail.trailing, 201);
        }
        assert_eq!(d.bytes_read, 132 + 85 * count as usize);
        assert_eq!(d.reader.slice, &[251]);
    }
}
