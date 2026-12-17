use evm::precompiles::*;
use std::io::BufRead;
fn main() {
    let state = SpotReadState {
        spot_tokens: &[1, 2],
        token_spots: &[vec![], vec![0], vec![1]],
        pairs: &[(3, [1, 2])].into(),
        token_pairs: &[(1, 3), (2, 3)].into(),
    };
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
            let mut input = [0; 32];
            input[28..].copy_from_slice(&id.to_be_bytes());
            let output = execute_spot_read_precompile(&input, 3112, &state, |i| {
                assert_eq!(index, i);
                state.spot_price(i, &books, &Default::default()).unwrap()
            });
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
    println!("matched {count} direct and encoded ABI outputs");
}
