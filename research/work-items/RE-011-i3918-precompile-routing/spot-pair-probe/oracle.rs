include!("../../../../src/evm/tests/spot_dense.rs");
use std::io::BufRead;
fn slot(m: &mut [u8], ctrl: usize, bucket: usize, tag: u8, row: u64) {
    let i = bucket & 63;
    m[ctrl + i] = tag;
    if i < 16 {
        m[ctrl + 64 + i] = tag;
    }
    put(m, ctrl - 8 * (i + 1), row);
}
fn main() {
    let books = [
        SpotBook {
            first_levels: [-10, 90],
            last_price: 50,
        },
        SpotBook {
            first_levels: [-99_999_970, 99_999_980],
            last_price: 99_999_975,
        },
    ];
    let mut n = 0;
    let mut bad = [0; 8];
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let [a, b, h, j, k, t]: [u64; 6] = line
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let x = k as usize & 63;
        let tag = (k >> 57) as u8;
        for case in 0..8 {
            let mut m = context_image(&books);
            for (off, v) in [
                (0x70, BASE + 0x2000),
                (0x78, 63),
                (0x90, a),
                (0x98, b),
                (0x100, BASE + 0x2300),
                (0x108, 63),
                (0x120, a),
                (0x128, b),
            ] {
                put(&mut m, off, v);
            }
            m[0x2000..0x2050].fill(255);
            m[0x2300..0x2350].fill(255);
            slot(&mut m, 0x2000, h as usize, (h >> 57) as u8, 0);
            slot(
                &mut m,
                0x2000,
                j as usize + usize::from(h & 63 == j & 63),
                (j >> 57) as u8,
                1,
            );
            let mut place = |i, byte, row| slot(&mut m, 0x2300, i, byte, row);
            match case {
                0 => place(x, tag, 1),
                1 => place(x, tag ^ 1, 1),
                2 => {
                    place(x, tag, 0);
                    place(x + 15, tag, 1);
                }
                3 => {
                    place(x, tag, 2);
                    place(x + 1, tag, 1);
                }
                4 => {
                    place(x, tag, 1);
                    put(&mut m, 0xf8, 4096);
                }
                5 => {
                    for i in 0..32 {
                        place(x + i, 128, 2);
                    }
                    place(x + 48, tag, 1);
                }
                6 | 7 => {
                    place(x, tag, 1);
                    let z = t as usize & 63;
                    if case == 7 {
                        place(z + usize::from(z == x), (t >> 57) as u8, 2);
                    }
                    // Peer's stored reverse points to pair nine. Its dense row
                    // would successfully select token one as the complement.
                    put(&mut m, 0x928, 9);
                    put(&mut m, 0xa18, 1);
                    put(&mut m, 0xa38, 2);
                }
                _ => unreachable!(),
            }
            for id in [0, 100_000_030] {
                let expected = match case {
                    3 | 7 => None,
                    1 if id != 0 => Some(ReadPrecompileOutput::Error("Invalid spot".into())),
                    _ => {
                        let mut bytes = vec![0; 32];
                        bytes[31] = if case == 1 || case == 6 { 50 } else { 27 };
                        Some(ReadPrecompileOutput::Ok {
                            gas_used: 3112,
                            bytes,
                        })
                    }
                };
                for actual in [run(&m, &books, id), native(&m, id, 3112)] {
                    if actual != expected {
                        if bad[case] == 0 {
                            println!("case={case} id={id} seeds={a},{b} actual={actual:?} expected={expected:?}");
                        }
                        bad[case] += 1;
                    }
                    n += 1;
                }
            }
        }
    }
    println!("comparisons={n} mismatches={bad:?}");
    assert_eq!((n, bad), (8192, [0; 8]));
}
