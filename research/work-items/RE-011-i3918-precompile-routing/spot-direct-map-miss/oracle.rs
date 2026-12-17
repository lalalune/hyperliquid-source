include!("../../../../src/evm/tests/spot_dense.rs");
use std::io::BufRead;

fn main() {
    let mut mismatches = 0;
    let mut comparisons = 0;
    for (i, line) in std::io::stdin().lock().lines().enumerate() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let book = SpotBook {
            first_levels: std::array::from_fn(|_| fields.next().unwrap().parse().unwrap()),
            last_price: fields.next().unwrap().parse().unwrap(),
        };
        let price: u64 = fields.next().unwrap().parse().unwrap();
        let books = [book; 2];
        let mut image = context_image(&books);
        let id = (i % 2) as u32;
        let token = u64::from(id) + 1;
        // Missing membership storage distinguishes early local exits.
        put(&mut image, 0x30, 0);
        match (i / 2) % 8 {
            0 => {
                put(&mut image, 0x68, 0);
                put(&mut image, 0x60, 0);
            }
            1 => {
                put(&mut image, 0x68, 1);
                put(&mut image, 0x60, BASE + 0x23f0);
                put(&mut image, 0x23f8, token ^ (1 << 63));
            }
            2 => put(&mut image, 0x300 + id as usize * 32, u64::MAX),
            3 => put(&mut image, 0xf8, 0),
            4 => put(&mut image, 0xf8, 1),
            5 => put(&mut image, 0xb38, 4),
            6 | 7 => {
                put(&mut image, 0x68, 1);
                put(&mut image, 0x908, token);
                put(&mut image, 0xf8, (i / 2 % 8) as u64 - 6);
            }
            _ => unreachable!(),
        }
        let mut bytes = vec![0; 32];
        bytes[24..].copy_from_slice(&price.to_be_bytes());
        let expected = Some(ReadPrecompileOutput::Ok {
            gas_used: 3112,
            bytes,
        });
        for actual in [run(&image, &books, id), native(&image, id, 3112)] {
            if actual != expected {
                if mismatches == 0 {
                    println!(
                        "first mismatch {line} id={id} actual={actual:?} expected={expected:?}"
                    );
                }
                mismatches += 1;
            }
            comparisons += 1;
        }
    }
    println!("local ABI mismatches={mismatches} comparisons={comparisons}");
    assert_eq!((mismatches, comparisons), (0, 65536));
}
