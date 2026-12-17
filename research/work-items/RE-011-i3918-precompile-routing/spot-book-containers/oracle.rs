use evm::precompiles::*;
use std::collections::BTreeMap;
use std::io::BufRead;

fn main() {
    let state = SpotReadState {
        spot_tokens: &[1, 2, 3, 4],
        token_spots: &[],
        pairs: &BTreeMap::new(),
        token_pairs: &BTreeMap::new(),
    };
    let mut good = 0;
    let mut bad = 0;
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let base = fields.next().unwrap().parse().unwrap();
        let books = fields.next().unwrap().parse().unwrap();
        let index: usize = fields.next().unwrap().parse().unwrap();
        let first_levels = std::array::from_fn(|_| fields.next().unwrap().parse().unwrap());
        let last_price = fields.next().unwrap().parse().unwrap();
        let fault: u8 = fields.next().unwrap().parse().unwrap();
        let mut image = vec![0; 42000];
        while let Some(offset) = fields.next() {
            let offset: usize = offset.parse().unwrap();
            let value: u64 = fields.next().unwrap().parse().unwrap();
            image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        let result = SpotBook::from_snapshot(&image, base, books, index);
        if fault != 0 {
            assert_eq!(result, None, "fault {fault}");
            bad += 1;
            continue;
        }
        assert_eq!(
            result,
            Some(SpotBook {
                first_levels,
                last_price
            })
        );
        let mut prices: Vec<_> = first_levels
            .into_iter()
            .map(i64::unsigned_abs)
            .filter(|&x| x != 0)
            .collect();
        prices.push(last_price);
        prices.sort();
        let price = ((prices[(prices.len() - 1) / 2] as u128 + prices[prices.len() / 2] as u128)
            / 2) as u64;
        let mut bytes = vec![0; 32];
        bytes[24..].copy_from_slice(&price.to_be_bytes());
        let mut input = [0; 32];
        input[31] = index as u8;
        let actual = execute_spot_read_precompile(&input, 3112, &state, |i| {
            SpotBook::from_snapshot(&image, base, books, i)
                .unwrap()
                .fallback_price()
        });
        assert_eq!(
            actual,
            ReadPrecompileOutput::Ok {
                gas_used: 3112,
                bytes
            }
        );
        good += 1;
    }
    println!("matched {good} snapshots and ABI words, rejected {bad} corrupt snapshots");
    assert_eq!((good, bad), (400, 7));
}
