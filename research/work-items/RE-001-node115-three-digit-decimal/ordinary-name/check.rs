use decimal::{OrdinaryResult::*, write_named_header};
use std::collections::BTreeMap;
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let input = std::fs::read_to_string(&args[1]).unwrap();
    let map: BTreeMap<_, u8> = input
        .lines()
        .rev()
        .take(81)
        .map(|s| {
            let (id, key) = s.split_once(' ').unwrap();
            (key.as_bytes(), id.parse().unwrap())
        })
        .collect();
    let mut table = std::fs::read(&args[2]).unwrap();
    let params: Vec<_> = args[3..7]
        .iter()
        .map(|a| u64::from_str_radix(a, 16).unwrap())
        .collect();
    let [short, mut max, even, odd] = params[..] else {
        panic!()
    };
    if args[7] == "quote" {
        table[34] = 0;
    }
    if args[7] == "limit" {
        max -= 1;
    }
    let mut count = 0;
    let mut check = |name: &[u8]| {
        let n = name.len() as u64;
        let (ok, id) = if n == 0 || n > max {
            (false, None)
        } else if n > short {
            (name.iter().all(|&b| table[b as usize] != 0), None)
        } else {
            let buf: Vec<_> = name.iter().map(|&b| table[b as usize]).collect();
            let tag = map.get(buf.as_slice()).copied();
            (tag.is_some() || !buf.contains(&0), tag)
        };
        for ptr in [0x123400u64, 0x123401] {
            for value in [b"ok", b"\rX"] {
                let mut dst = [0xa5; 65];
                let mut expected = dst;
                let scratch = std::array::from_fn(|i| i as u8 + 11);
                let (copy, result) = write_named_header(
                    name,
                    value,
                    ptr.try_into().unwrap(),
                    0x567800u64.try_into().unwrap(),
                    scratch,
                    &mut dst,
                );
                let custom = ok && id.is_none();
                assert_eq!(
                    copy.is_some(),
                    custom,
                    "length={n} first={:?}",
                    name.first()
                );
                if custom {
                    assert_eq!(copy, Some(name));
                }
                let want = if ok && value == b"ok" {
                    let mut words = [even, ptr, n, ptr + 1, even, 0x567800, 2, 0x567801];
                    if ptr % 2 == 1 {
                        words[0] = odd;
                        words[3] = ptr;
                    }
                    for (dest, w) in expected.chunks_exact_mut(8).zip(words) {
                        dest.copy_from_slice(&w.to_le_bytes());
                    }
                    if let Some(tag) = id {
                        expected[..8].fill(0);
                        expected[8] = tag;
                        expected[9..32].copy_from_slice(&scratch[9..]);
                    }
                    expected[64] = 0;
                    Accepted(value)
                } else {
                    expected[0] = 7;
                    expected[64] = 8;
                    Rejected {
                        release_parsed_name: custom,
                    }
                };
                assert_eq!((result, dst), (want, expected));
                count += 1;
            }
        }
    };
    check(&[]);
    for &key in map.keys() {
        check(key);
    }
    for n in 1..=66 {
        let mut buf = vec![b'x'; n];
        for pos in 0..n {
            for b in 0..=255 {
                buf[pos] = b;
                check(&buf);
            }
            buf[pos] = b'x';
        }
    }
    for n in [65534, 65535, 65536, 65537] {
        let mut buf = vec![b'x'; n];
        check(&buf);
        buf[n - 1] = 0;
        check(&buf);
    }
    println!("{count} name and value comparisons passed");
}
