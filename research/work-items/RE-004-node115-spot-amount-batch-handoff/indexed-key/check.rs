use node115_spot_scalar_conversions::indexed::*;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let mut it = v.into_iter();
        let mut next = || it.next().unwrap();
        let base = next();
        let mut record = [0; 64];
        record[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
        record[24] = 1;
        macro_rules! table {
            ($name:ident,$n:literal) => {
                let seeds = [next(), next()];
                let rows: Vec<[u64; $n]> = (0..next())
                    .map(|_| std::array::from_fn(|_| next()))
                    .collect();
                let buckets: Vec<_> = (0..next()).map(|_| next() as usize).collect();
                let controls: Vec<_> = (0..next()).map(|_| next() as u8).collect();
                let $name = LinkTable {
                    seeds,
                    rows: &rows,
                    buckets: &buckets,
                    controls: &controls,
                };
            };
        }
        table!(tokens, 2);
        table!(sides, 3);
        assert_eq!(it.next(), None);
        match indexed_asset_key(&record, &[[0, 0], [base, 0]], &tokens, &sides) {
            Ok(Some(key)) => println!("{key}"),
            Err(e) => println!("{e:?}"),
            _ => panic!(),
        }
    }
}
