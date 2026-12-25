mod posix_recurrence;
mod tz_info;
enum MappedLocalTime<T> {
    None,
    Single(T),
    Ambiguous(T, T),
}
fn block(wide: bool, times: &[i64], indices: &[u8]) -> Vec<u8> {
    let mut data = vec![0; 20];
    data[..4].copy_from_slice(b"TZif");
    if wide {
        data[4] = b'3';
    }
    for n in [0, 0, 0, times.len() as u32, 3, 1] {
        data.extend(n.to_be_bytes());
    }
    for &x in times {
        if wide {
            data.extend(x.to_be_bytes());
        } else {
            data.extend(i32::try_from(x).unwrap().to_be_bytes());
        }
    }
    data.extend(indices);
    for offset in [-7200i32, 0, 3600] {
        data.extend(offset.to_be_bytes());
        data.extend([(offset > 0) as u8, 0]);
    }
    data.push(0);
    if !wide {
        return data;
    }
    let mut first = block(false, &[], &[]);
    first[4] = b'2';
    first.extend(data);
    first.extend(b"\n\n");
    first
}

fn main() {
    let mut counts = [0usize; 3];
    for wide in [false, true] {
        let (min, max) = if wide {
            (i64::MIN, i64::MAX)
        } else {
            (i32::MIN as i64, i32::MAX as i64)
        };
        let mut verify = |times: &[i64], indices: &[u8]| {
            let bytes = block(wide, times, indices);
            let mut queries = vec![i64::MIN, -1, 0, 1, i64::MAX];
            for &t in times {
                queries.extend([t.saturating_sub(1), t, t.saturating_add(1)]);
            }
            let actual = posix_recurrence::TzifBlock::select(&bytes)
                .unwrap()
                .explicit_table()
                .map(|table| {
                    queries
                        .iter()
                        .map(|&q| {
                            let row = table.at_utc(q);
                            (row.offset, row.daylight)
                        })
                        .collect::<Vec<_>>()
                });
            assert_eq!(
                actual,
                tz_info::expected(&bytes, &queries),
                "{wide} {times:?} {indices:?}"
            );
            counts[actual.is_some() as usize] += 1;
            counts[2] += actual.map_or(0, |v| v.len());
        };
        verify(&[], &[]);
        for a in [min, -1, 0, 1, max] {
            for b in [min, -1, 0, 1, max] {
                for i in 0..=255 {
                    verify(&[a, b], &[i, 2]);
                    verify(&[a, b], &[1, i]);
                }
            }
        }
        for n in 1..=128 {
            verify(
                &(0..n).map(|i| i * 19 - 500).collect::<Vec<_>>(),
                &(0..n).map(|i| ((i + 1) % 3) as u8).collect::<Vec<_>>(),
            );
        }
    }
    println!("invalid / valid / UTC queries {counts:?}");
}
