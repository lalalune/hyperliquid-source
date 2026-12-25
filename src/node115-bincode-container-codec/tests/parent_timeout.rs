use bincode_fork::*;

fn input() -> Vec<u8> {
    let mut bytes = vec![0; 63];
    bytes[23] = 1;
    bytes[24] = 42;
    bytes
}

fn decoder(slice: &[u8], limit: Option<usize>) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice },
        config: Configuration { limit },
        bytes_read: 0,
    }
}

#[test]
fn timed_reservations_at_every_cut() {
    let mut wire = input();
    wire.extend([251, 2, 0]);
    for marker in [254, 255] {
        wire.extend([marker; 20]);
        wire.extend(1..=9);
        wire.push(marker);
    }
    for end in 66..=126 {
        for limit in [Some(347), Some(348), None] {
            let mut d = decoder(&wire[..end], limit);
            let result = decode_through_parent(&mut d);
            let (cursor, charge) = if limit == Some(347) {
                assert!(matches!(result, Err(DecodeError::LimitExceeded)));
                (66, 348)
            } else if end == 126 {
                let CertificateMap::Small(rows) = result.unwrap().timed.unwrap() else {
                    panic!()
                };
                assert_eq!(rows.len(), 2);
                assert_eq!(rows[1].1.word, 1);
                assert_eq!(rows[1].1.tail.first, [2, 3, 4, 5]);
                assert_eq!(rows[1].1.tail.second, [6, 7, 8, 9]);
                assert_eq!(rows[1].1.tail.trailing, 255);
                (126, 326)
            } else {
                let row = (end - 66) / 30;
                let start = 66 + 30 * row;
                let (missing, cursor, fee) = match end - start {
                    n @ 0..=19 => (20 - n, start, 20),
                    20 => (1, end, 28),
                    21..=24 => (1, end, 60),
                    25..=28 => (1, end, 92),
                    _ => (1, end, 93),
                };
                assert!(
                    matches!(result,Err(DecodeError::UnexpectedEnd{additional}) if additional==missing)
                );
                (cursor, 140 + (1 - row) * 104 + row * 93 + fee)
            };
            assert_eq!(d.reader.slice, &wire[cursor..end]);
            assert_eq!(d.bytes_read, if limit.is_some() { charge } else { 0 });
        }
    }
}

#[test]
fn timed_length_and_word_failures() {
    for (count, charge) in [
        (u64::MAX, 140),
        (u64::MAX / 104, 140),
        (10083, 140 + 10083 * 104),
    ] {
        let mut wire = input();
        wire.push(253);
        wire.extend(count.to_le_bytes());
        wire.push(99);
        let mut d = decoder(&wire, Some(1 << 20));
        assert!(matches!(
            decode_through_parent(&mut d),
            Err(DecodeError::LimitExceeded)
        ));
        assert_eq!(d.reader.slice, &[99]);
        assert_eq!(d.bytes_read, charge);
    }
    for position in 0..9 {
        for n in [1, 8, 9] {
            let mut wire = input();
            wire.push(2);
            wire.resize(84 + position, 0);
            wire.resize(wire.len() + n, 254);
            let mut d = decoder(&wire, Some(348));
            let Err(DecodeError::InvalidIntegerType { expected, found }) =
                decode_through_parent(&mut d)
            else {
                panic!()
            };
            assert_eq!(expected as u8, if n == 9 { 2 } else { 3 });
            assert_eq!(found as u8, 4);
            assert_eq!(d.reader.slice.len(), n - usize::from(n < 9));
            assert_eq!(
                d.bytes_read,
                244 + match position {
                    0 => 28,
                    1..=4 => 60,
                    _ => 92,
                }
            );
        }
    }
}

#[test]
fn direct_suffix_and_timed_map_boundaries() {
    let mut direct = [0; 63];
    direct[62] = 255;
    let mut d = decoder(&direct, Some(124));
    assert!(decode_through_parent(&mut d).unwrap().timed.is_none());
    assert_eq!(d.reader.slice, &[255]);
    for (count, keys) in [(0u8, 0), (20, 10), (21, 10), (65, 64), (65, 65), (130, 65)] {
        let mut wire = input();
        wire.push(count);
        for i in 0..count {
            wire.extend([keys - i % keys; 20]);
            wire.push(253);
            wire.extend((u64::MAX - i as u64).to_le_bytes());
            wire.extend([i; 9]);
        }
        wire.push(254);
        let mut d = decoder(&wire, Some(140 + 104 * count as usize));
        let parent = decode_through_parent(&mut d).unwrap();
        assert_eq!(parent.prefix.timeout_word, Some(42));
        let entries: Vec<_> = match parent.timed.unwrap() {
            CertificateMap::Small(q) => {
                assert!(keys <= 64);
                q.into()
            }
            CertificateMap::Large(m) => {
                assert!(keys > 64);
                m.into_iter().collect()
            }
        };
        assert_eq!(entries.len(), keys as usize);
        for (key, (address, v)) in (1..=keys).zip(entries) {
            let last = (0..count).rev().find(|i| keys - i % keys == key).unwrap();
            assert_eq!(address, [key; 20]);
            assert_eq!(v.word, u64::MAX - last as u64);
            assert_eq!(v.tail.trailing, last);
            assert_eq!(v.tail.second, [last as u64; 4]);
        }
        assert_eq!(d.bytes_read, 140 + 93 * count as usize);
        assert_eq!(d.reader.slice, &[254]);
    }
}

#[test]
fn timed_count_follows_complete_nonempty_certificate() {
    let mut wire = input();
    wire[62] = 1;
    wire.extend([7; 20]);
    wire.extend([4; 9]);
    wire.push(1);
    wire.extend([7; 20]);
    wire.extend([5; 10]);
    wire.push(88);
    for limit in [328, 329] {
        let mut d = decoder(&wire, Some(limit));
        let result = decode_through_parent(&mut d);
        if limit == 328 {
            assert!(matches!(result, Err(DecodeError::LimitExceeded)));
            assert_eq!(d.reader.slice, &wire[93..]);
            assert_eq!(d.bytes_read, 329);
        } else {
            let parent = result.unwrap();
            let CertificateMap::Small(first) = parent.certificate else {
                panic!()
            };
            let Some(CertificateMap::Small(second)) = parent.timed else {
                panic!()
            };
            assert_eq!(first[0].0, second[0].0);
            assert_eq!(first[0].1.trailing, 4);
            assert_eq!(second[0].1.word, 5);
            assert_eq!(second[0].1.tail.trailing, 5);
            assert_eq!(d.reader.slice, &[88]);
            assert_eq!(d.bytes_read, 318);
        }
    }
}
