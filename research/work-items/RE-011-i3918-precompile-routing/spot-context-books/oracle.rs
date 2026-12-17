include!("../../../../src/evm/tests/spot_dense.rs");
use std::io::BufRead;
fn main() {
    let mut count = 0;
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
        for id in [index as u32, 100_000_030 + index as u32] {
            let output = native(&context_image(&books), id, 3112).unwrap();
            assert_eq!(
                output,
                ReadPrecompileOutput::Ok {
                    gas_used: 3112,
                    bytes: bytes.clone()
                },
                "{line}"
            );
            count += 1;
        }
    }
    assert_eq!(count, 40000);
    println!("matched {count} context ring + tree direct and encoded ABI outputs");
}
