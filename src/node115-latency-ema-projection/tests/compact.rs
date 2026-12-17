use node115_latency_ema_projection::{compact_adjacent, Row};

#[test]
fn last_payload_of_each_adjacent_run_survives() {
    for len in 0..=8 {
        for mask in 0..1usize << len {
            for lane in 0..20 {
                let mut rows: Vec<_> = (0..len)
                    .map(|i| {
                        let mut key = [0; 20];
                        key[lane] = ((mask >> i) & 1) as u8;
                        Row {
                            key,
                            value: f64::from_bits(0x7ff8_0000_0000_0000 + i as u64),
                        }
                    })
                    .collect();
                // Keep a row iff its successor differs or does not exist.
                let expected: Vec<_> = (0..len)
                    .filter(|&i| i + 1 == len || rows[i].key != rows[i + 1].key)
                    .map(|i| (rows[i].key, rows[i].value.to_bits()))
                    .collect();
                let allocation = (rows.as_ptr(), rows.capacity());
                compact_adjacent(&mut rows);
                assert_eq!(allocation, (rows.as_ptr(), rows.capacity()));
                assert!(rows.iter().map(|r| (r.key, r.value.to_bits())).eq(expected));
            }
        }
    }
}
