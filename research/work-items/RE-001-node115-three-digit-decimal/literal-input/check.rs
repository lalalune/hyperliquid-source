use decimal::{HeaderPrefix::*, LiteralInput::*, header_integer, literal_input};
fn main() {
    let v: Vec<_> = std::env::args()
        .skip(1)
        .map(|s| s.parse::<u64>().unwrap())
        .collect();
    let [s1, s2, s3, low, eof, long, short, missing] = v[..] else {
        panic!()
    };
    let mut count = 0;
    for (kind, width) in [(Four, 4), (Six, 6), (Seven, 7)] {
        let mask = (!(255u32 << width)) as u8;
        let mut check = |data: &[u8]| {
            let mut pos = 1;
            let actual = header_integer(data, &mut pos, kind);
            let bytes = &data[1..];
            let (expected, used) = if bytes.is_empty() {
                (Err(eof as u8), 0)
            } else if bytes[0] & mask != mask {
                (Ok((bytes[0] & mask) as u64), 1)
            } else {
                let tail = &bytes[1..bytes.len().min(5)];
                if let Some(stop) = tail.iter().position(|&b| (b as i8) >= 0) {
                    let mut lanes = [0; 4];
                    for i in 0..=stop {
                        lanes[i] = tail[i] as u64 & low;
                    }
                    let sum = ((lanes[0] + mask as u64) & 255)
                        + (lanes[1] << s1)
                        + (lanes[2] << s2)
                        + (lanes[3] << s3);
                    (Ok(sum), stop + 2)
                } else if tail.len() == 4 {
                    (Err(long as u8), 5)
                } else {
                    (Err(eof as u8), bytes.len())
                }
            };
            assert_eq!((actual, pos), (expected, 1 + used), "{data:?}");
            count += 1;
        };
        check(&[0]);
        for a in 0..=255 {
            check(&[0, a]);
            for b in 0..=255 {
                check(&[0, a, b]);
                for tail in [[a | 128, b, 0], [255, a | 128, b], [a | 128, b | 128, 255]] {
                    let row = [0, mask, 255, tail[0], tail[1], tail[2], 0];
                    for end in 4..=7 {
                        check(&row[..end]);
                    }
                }
            }
        }
    }
    println!("integer results and offsets {count}");
    let mut n = 0;
    for inc in [false, true] {
        let start = if inc { 64 } else { 0 };
        let mut case = |buf: &[u8], used, expected: Result<decimal::LiteralInput<'static>, u8>| {
            let mut pos = 0;
            let actual = literal_input(buf, &mut pos, inc);
            assert_eq!((actual, pos), (expected, used));
            n += 1;
        };
        case(&[], 0, Err(eof as u8));
        case(&[start + 1, 0], 1, Ok(Indexed(1)));
        case(&[start], 1, Err(missing as u8));
        case(&[start, 127], 2, Err(eof as u8));
        case(&[start, 2, 65], 2, Err(short as u8));
        case(&[start, 0], 2, Err(missing as u8));
        case(&[start, 1, 65, 2, 66], 4, Err(short as u8));
        case(&[start, 1, 65, 127, 128], 5, Err(eof as u8));
        case(
            &[start, 0, 0, 1],
            3,
            Ok(Raw {
                name: b"",
                value: b"",
            }),
        );
        case(
            &[start, 129, 65],
            2,
            Ok(Encoded {
                name: None,
                length: 1,
            }),
        );
        case(
            &[start, 1, 65, 129, 66],
            4,
            Ok(Encoded {
                name: Some(b"A"),
                length: 1,
            }),
        );
        case(&[start, 130, 65], 2, Err(short as u8));
        case(
            &[start, 1, 120, 1, 118, 0],
            5,
            Ok(Raw {
                name: b"x",
                value: b"v",
            }),
        );
        let mut buf = vec![start, 127, 0];
        buf.extend([120; 127]);
        buf.extend([127, 1]);
        buf.extend([118; 128]);
        case(
            &buf,
            260,
            Ok(Raw {
                name: &[120; 127],
                value: &[118; 128],
            }),
        );
    }
    println!("literal routing and offsets {n}");
}
