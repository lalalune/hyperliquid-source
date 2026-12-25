mod posix_recurrence;
mod tz_info;
enum MappedLocalTime<T> {
    None,
    Single(T),
    Ambiguous(T, T),
}
fn main() {
    let mut counts = [0usize; 4];
    let step = 2419199i64;
    for wide in [false, true] {
        let max = if wide { i64::MAX } else { i32::MAX as i64 };
        let mut verify = |leaps: &[(i64, i32)], active: bool| {
            let mut bytes = vec![0; 44];
            bytes[..4].copy_from_slice(b"TZif");
            if wide {
                bytes[4] = b'3';
                bytes[39] = 1;
                bytes[43] = 1;
                bytes.extend([0; 7]);
                bytes.extend_from_within(..44);
            }
            let base = bytes.len() - 44;
            bytes[base + 31] = leaps.len() as u8;
            bytes[base + 35] = if active { 3 } else { 0 };
            bytes[base + 39] = 2;
            bytes[base + 43] = 1;
            let word = |x: i64| x.to_be_bytes()[if wide { 0 } else { 4 }..].to_vec();
            if active {
                for x in [1, step, step + 2] {
                    bytes.extend(word(x));
                }
                bytes.extend([1, 0, 1]);
            }
            bytes.extend([0; 6]);
            bytes.extend([0, 0, 14, 16, 1, 0, 0]);
            let mut queries = vec![i64::MIN, i64::MAX, i64::MAX - 1];
            for &(x, c) in leaps {
                bytes.extend(word(x));
                bytes.extend(c.to_be_bytes());
                for d in -4..=4 {
                    queries.push(x.saturating_add(d));
                }
            }
            if wide {
                bytes.extend(b"\n\n");
            }
            let got = posix_recurrence::TzifBlock::select(&bytes)
                .unwrap()
                .leap_history()
                .map(|h| {
                    queries
                        .iter()
                        .map(|&q| h.at_unix(q).map(|r| r.offset))
                        .collect::<Vec<_>>()
                });
            assert_eq!(
                got,
                tz_info::expected(&bytes, &queries),
                "{wide} {active} {leaps:?}"
            );
            counts[got.is_some() as usize] += 1;
            if let Some(rows) = got {
                counts[2] += rows.len();
                counts[3] += rows.iter().filter(|r| r.is_none()).count();
            }
        };
        for active in [false, true] {
            for x in [-1, 0, 1, max] {
                for c in [i32::MIN, -2, -1, 0, 1, 2, i32::MAX] {
                    verify(&[(x, c)], active);
                    for y in [-max, 0, step - 1, step, step + 1, step + 2, max] {
                        for d in [i32::MIN, -3, -2, -1, 0, 1, 2, 3, i32::MAX] {
                            verify(&[(x, c), (y, d)], active);
                        }
                    }
                }
            }
            for bits in 0..256 {
                let mut total = 0;
                let rows = (0..8)
                    .map(|i| {
                        total += if bits & (1 << i) == 0 { -1 } else { 1 };
                        (i * step, total)
                    })
                    .collect::<Vec<_>>();
                verify(&rows, active);
            }
        }
    }
    println!("invalid / valid / queries / overflow {counts:?}");
}
