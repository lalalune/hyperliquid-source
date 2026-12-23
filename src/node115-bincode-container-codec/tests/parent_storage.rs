use bincode_fork::*;

#[test]
fn distinct_count_controls_storage_and_wire_count_controls_budget() {
    for (count, distinct) in [
        (0u8, 0),
        (1, 1),
        (64, 64),
        (65, 64),
        (65, 65),
        (130, 65),
        (130, 1),
    ] {
        let mut wire = vec![0; 61];
        wire.push(count);
        for i in 0..count {
            wire.extend([distinct - i % distinct; 20]);
            wire.extend([i; 8]);
            wire.push(255 - i);
        }
        wire.push(254);
        let mut d = DecoderImpl {
            reader: SliceReader { slice: &wire },
            config: Configuration {
                limit: Some(124 + 96 * count as usize),
            },
            bytes_read: 0,
        };
        let (_, map) = decode_parent_certificate(&mut d).unwrap();
        let entries: Vec<_> = match map {
            CertificateMap::Small(q) => {
                assert!(distinct <= 64);
                assert_eq!(q.capacity(), distinct as usize);
                assert!(q.as_slices().1.is_empty());
                q.into()
            }
            CertificateMap::Large(m) => {
                assert!(distinct > 64);
                m.into_iter().collect()
            }
        };
        assert_eq!(entries.len(), distinct as usize);
        for (key, (address, tail)) in (1..=distinct).zip(entries) {
            let last = (0..count)
                .rev()
                .find(|i| distinct - i % distinct == key)
                .unwrap();
            assert_eq!(address, [key; 20]);
            assert_eq!(tail.first, [last as u64; 4]);
            assert_eq!(tail.second, tail.first);
            assert_eq!(tail.trailing, 255 - last);
        }
        assert_eq!(d.bytes_read, 124 + 85 * count as usize);
        assert_eq!(d.reader.slice, &[254]);
    }
}
