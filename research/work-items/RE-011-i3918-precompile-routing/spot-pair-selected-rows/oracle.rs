include!("../../../../src/evm/tests/spot_dense.rs");
use std::io::BufRead;
fn main() {
    let mut count = 0;
    let mut mismatches = 0;
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let index: usize = fields.next().unwrap().parse().unwrap();
        let mut books: [SpotBook; 2] = std::array::from_fn(|_| SpotBook {
            first_levels: std::array::from_fn(|_| fields.next().unwrap().parse().unwrap()),
            last_price: fields.next().unwrap().parse().unwrap(),
        });
        books.swap(0, index);
        let price: u64 = fields.next().unwrap().parse().unwrap();
        let mut bytes = vec![0; 32];
        bytes[24..].copy_from_slice(&price.to_be_bytes());
        let mut image = context_image(&books);
        // Unselected singleton with no payload. Advertise additional spot
        // and token rows beyond the captured prefix.
        put(&mut image, 0x460, 1);
        put(&mut image, 0x38, 4096);
        put(&mut image, 0x20, 4096);
        let expected = Some(ReadPrecompileOutput::Ok {
            gas_used: 3112,
            bytes,
        });
        for id in [index as u32, 100_000_030 + index as u32] {
            for actual in [run(&image, &books, id), native(&image, id, 3112)] {
                if actual != expected {
                    if mismatches == 0 {
                        println!("first {line} id={id} actual={actual:?} expected={expected:?}");
                    }
                    mismatches += 1;
                }
                count += 1;
            }
        }
    }
    println!("selected rows mismatches={mismatches} comparisons={count}");
    assert_eq!((mismatches, count), (0, 80000));
}
