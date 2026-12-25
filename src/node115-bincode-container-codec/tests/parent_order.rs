use bincode_fork::*;

fn row(address: [u8; 20], marker: u8) -> CertificateRow {
    CertificateRow {
        address,
        tail: CertificateTail {
            first: [marker as u64; 4],
            second: [200 - marker as u64; 4],
            trailing: 255 - marker,
        },
    }
}

#[test]
fn adjacent_only_and_all_twenty_key_bytes() {
    for index in 0..20 {
        let a = [0; 20];
        let mut b = a;
        b[index] = 255;
        let mut rows = vec![row(a, 0), row(a, 1), row(b, 2), row(b, 3), row(a, 4)];
        compact_certificate_rows(&mut rows);
        assert_eq!(rows, [row(a, 1), row(b, 3), row(a, 4)]);
        normalize_certificate_rows(&mut rows);
        assert_eq!(rows, [row(a, 4), row(b, 3)]);
    }
}

#[test]
fn stable_wire_order_across_sort_dispatch() {
    for count in [0u8, 1, 2, 3, 19, 20, 21, 22, 63, 64, 65, 128] {
        let mut wire = vec![0; 61];
        wire.push(count);
        let mut expected = std::collections::BTreeMap::new();
        for i in 0..count {
            let mut address = [0; 20];
            address[0] = if i % 2 == 0 { 128 } else { 127 };
            address[19] = 255 - i % 5;
            wire.extend(address);
            wire.extend([i; 4]);
            wire.extend([200 - i; 4]);
            wire.push(255 - i);
            expected.insert(address, row(address, i));
        }
        wire.push(77);
        let mut d = DecoderImpl {
            reader: SliceReader { slice: &wire },
            config: Configuration {
                limit: Some(124 + 96 * count as usize),
            },
            bytes_read: 0,
        };
        let (_, rows) = decode_ordered_parent_rows(&mut d).unwrap();
        assert_eq!(rows, expected.into_values().collect::<Vec<_>>());
        assert_eq!(d.bytes_read, 124 + count as usize * 85);
        assert_eq!(d.reader.slice, &[77]);
    }
}
