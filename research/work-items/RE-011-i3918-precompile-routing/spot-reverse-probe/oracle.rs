include!("../../../../src/evm/tests/spot_dense.rs");
use std::io::BufRead;
const CTRL: usize = 0x2000;
fn slot(m: &mut [u8], bucket: usize, tag: u8, row: u64) {
    let i = bucket & 63;
    m[CTRL + i] = tag;
    if i < 16 {
        m[CTRL + 64 + i] = tag;
    }
    put(m, CTRL - 8 * (i + 1), row);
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
    let mut bad = [0; 7];
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let [a, b, h, j, _, _]: [u64; 6] = line
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let x = h as usize & 63;
        let y = j as usize & 63;
        let tag = (h >> 57) as u8;
        let peer = (j >> 57) as u8;
        for case in 0..7 {
            let mut m = context_image(&books);
            for (off, v) in [(0x70, BASE + CTRL as u64), (0x78, 63), (0x90, a), (0x98, b)] {
                put(&mut m, off, v);
            }
            m[CTRL..CTRL + 80].fill(255);
            // Peer reachable in its first group. Reserve four slots for the local query.
            let mut p = y;
            while [x, (x + 1) & 63, (x + 15) & 63, (x + 48) & 63].contains(&p) {
                p = (p + 1) & 63;
            }
            if case != 2 {
                slot(&mut m, p, peer, 1);
            }
            match case {
                0 => slot(&mut m, x, tag, 0),
                1 => slot(&mut m, x, tag ^ 1, 0),
                2 => slot(&mut m, x, tag, 0),
                3 => {
                    slot(&mut m, x, tag, 2);
                    slot(&mut m, x + 1, tag, 0);
                }
                4 => {
                    slot(&mut m, x, tag, 1);
                    slot(&mut m, x + 15, tag, 0);
                }
                5 => {
                    for i in 0..32 {
                        if (x + i) & 63 != p {
                            slot(&mut m, x + i, 128, 2);
                        }
                    }
                    slot(&mut m, x + 48, tag, 0);
                }
                _ => {
                    slot(&mut m, x, tag, 0);
                    put(&mut m, 0x68, 4096);
                }
            }
            for id in [0, 100_000_030] {
                let expected = match case {
                    3 => None,
                    1 if id != 0 => Some(ReadPrecompileOutput::Error("Invalid spot".into())),
                    _ => {
                        let mut bytes = vec![0; 32];
                        bytes[31] = if case == 1 || case == 2 { 50 } else { 27 };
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
    assert_eq!((n, bad), (7168, [0; 7]));
}
