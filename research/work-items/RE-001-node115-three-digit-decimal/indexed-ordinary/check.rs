use decimal::{HeaderRing, LiteralBuffer, OrdinaryResult::*};

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let constants: Vec<_> = args[2..]
        .iter()
        .map(|s| u64::from_str_radix(s, 16).unwrap())
        .collect();
    let [del, limit, tab, empty, even, odd] = constants[..] else {
        panic!()
    };
    let ring = HeaderRing {
        capacity: 1,
        head: 0,
        base: 8192,
        length: 1,
    };
    let buffer = |size, owner| LiteralBuffer {
        data: 1024,
        length: size,
        capacity: size + 7,
        cursor: 1,
        owner,
        references: 5,
    };
    let mut count = 0;
    for row in std::fs::read_to_string(&args[1]).unwrap().lines() {
        let a: Vec<_> = row.split_whitespace().collect();
        if a[2] != "0" {
            continue;
        }
        let index = a[0].parse::<u8>().unwrap();
        let id = a[3].parse::<u8>().unwrap();
        for incremental in [false, true] {
            for owner in [1, 4096] {
                for ptr in [512u64, 513] {
                    for byte in 0..=256u16 {
                        let mut bytes = vec![0xaa];
                        if incremental {
                            bytes.push(64 + index)
                        } else {
                            bytes.extend([15, index - 15])
                        }
                        let v = [32, byte as u8, 255];
                        let value = if byte == 256 { &v[..0] } else { &v[..] };
                        bytes.push(value.len() as u8);
                        bytes.extend(value);
                        let end = bytes.len() as u64;
                        if incremental {
                            bytes.push(0)
                        }
                        let mut b = buffer(bytes.len() as u64, owner);
                        let mut out = [0xa5; 65];
                        let mut want = out;
                        let result = b.write_indexed_ordinary(
                            &bytes,
                            incremental,
                            ring,
                            8192,
                            ptr.try_into().unwrap(),
                            &mut out,
                        );
                        let x = byte as u64;
                        let expected = if x == del || (x <= limit && x != tab) {
                            want[0] = 7;
                            want[64] = 8;
                            Rejected {
                                release_parsed_name: false,
                            }
                        } else {
                            want[..8].fill(0);
                            want[8] = id;
                            let words = match (value.len(), ptr % 2) {
                                (0, _) => [empty, 1, 0, 0],
                                (_, 0) => [even, ptr, 3, ptr + 1],
                                _ => [odd, ptr, 3, ptr],
                            };
                            for (slot, w) in want[32..64].chunks_exact_mut(8).zip(words) {
                                slot.copy_from_slice(&w.to_le_bytes());
                            }
                            want[64] = 0;
                            Accepted(value)
                        };
                        assert_eq!(result, Some(expected));
                        assert_eq!(out, want);
                        assert_eq!(
                            b,
                            LiteralBuffer {
                                data: 1024 + end,
                                length: incremental as u64,
                                capacity: 7 + incremental as u64,
                                cursor: 0,
                                owner: if owner == 1 { 8192 } else { owner },
                                references: if owner == 1 { 1 } else { 5 }
                            }
                        );
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 47 * 8 * 257);
    for bytes in [
        [0, 64, 0],
        [0, 72, 0],
        [0, 126, 0],
        [0, 79, 128],
        [0, 79, 1],
    ] {
        let mut b = buffer(3, 1);
        let mut out = [9; 65];
        assert_eq!(
            b.write_indexed_ordinary(&bytes, true, ring, 8192, 512.try_into().unwrap(), &mut out),
            None
        );
        assert_eq!((b, out), (buffer(3, 1), [9; 65]));
    }
    println!("{count} ordinary replacements/rejections and five exclusions passed");
}
