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
        put(&mut image, 0x210, BASE + 0x2200);
        put(&mut image, 0x2208, token);
        image[0x2262] = 1;
        for field in [0x30, 0x60, 0xf0] {
            put(&mut image, field, 0);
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
