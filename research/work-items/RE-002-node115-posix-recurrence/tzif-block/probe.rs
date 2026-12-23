mod posix_recurrence;
mod tz_info;
enum MappedLocalTime<T> {
    None,
    Single(T),
    Ambiguous(T, T),
}
fn block(tag: u8, width: usize, counts: [u32; 6]) -> Vec<u8> {
    let mut data = vec![0; 20];
    data[..4].copy_from_slice(b"TZif");
    data[4] = tag;
    for n in counts {
        data.extend(n.to_be_bytes());
    }
    let [u, s, l, t, k, c] = counts.map(|n| n as usize);
    data.extend((0..u + s + l * (width + 4) + t * (width + 1) + k * 6 + c).map(|i| i as u8));
    data
}
fn main() {
    let mut counts = [0; 3];
    let mut verify = |data: &[u8]| {
        let actual = posix_recurrence::TzifBlock::select(data).map(|v| {
            (
                v.version,
                v.time_width,
                [
                    v.times,
                    v.indices,
                    v.types,
                    v.names,
                    v.leaps,
                    v.standard,
                    v.universal,
                ],
                v.footer,
            )
        });
        counts[actual.map_or(0, |v| if v.3.is_none() { 1 } else { 2 })] += 1;
        assert_eq!(actual, tz_info::expected(data), "{data:?}");
    };
    for first in [0, b'2', b'3'] {
        for second in [0, b'2', b'3'] {
            for fields in [
                [0, 0, 0, 0, 1, 1],
                [2, 0, 1, 3, 2, 8],
                [0, 3, 2, 1, 3, 257],
                [2, 2, 3, 4, 2, 10],
            ] {
                let mut data = block(first, 4, fields);
                let mut headers = vec![0];
                if first != 0 {
                    headers.push(data.len());
                    data.extend(block(second, 8, fields));
                    data.extend(b"\nUTC0\n");
                }
                for i in 0..=data.len() {
                    verify(&data[..i]);
                }
                for h in headers {
                    for i in h..h + 44 {
                        let original = data[i];
                        for byte in 0..=255 {
                            data[i] = byte;
                            verify(&data);
                        }
                        data[i] = original;
                    }
                }
                data.push(1);
                verify(&data);
            }
        }
    }
    println!("invalid / narrow / wide {counts:?}");
}
