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
        use node115_spot_scalar_conversions::*;
        for mode in 0..5 {
            let mut value = [0u8; 104];
            value[0] = 1;
            value[56..64].copy_from_slice(&123456789u64.to_le_bytes());
            match mode {
                1 => value[8] = 1,  // queue
                2 => value[34] = 2, // absent
                3 => value[24] = 1, // no decimal rows
                4 => value[0] = 2,  // pair stop
                _ => {}
            }
            let mut store = if mode % 2 == 0 {
                SideTwoStore::Tree([(9, value)].into())
            } else {
                SideTwoStore::Ring([(9, value)].into())
            };
            let event = SideTwoEvent {
                account: [1; 20],
                key: 9,
                tag: 200,
                word: 0,
                rows: &[],
            };
            let mut heap = vec![];
            let result = store.process_indexed_quantities(
                event,
                &[[!base, 0], [base, 0]],
                &[],
                (&tokens, &sides),
                [[0; 12]; 3],
                &mut heap,
            );
            assert_eq!(store.selected(9).is_some(), mode == 1);
            assert_eq!(heap.len(), usize::from(mode == 1));
            match (mode, result) {
                (0, Ok((_, QuantityContinuation::TreeRemoval(Ok(_)), Some(entry)))) => {
                    assert_eq!(
                        entry.scalars.fixed_eight.to_bits(),
                        1.23456789_f64.to_bits()
                    );
                    println!("{}", entry.asset);
                }
                (0, Err(BatchError::Lookup(e))) => println!("{e:?}"),
                (1, Ok((_, QuantityContinuation::Queued, None)))
                | (2, Ok((_, QuantityContinuation::TreeRemoval(Err(212)), None)))
                | (4, Err(BatchError::Lookup(LookupError::PairIndex))) => {}
                (3, answer) => {
                    let stop = answer.unwrap_err();
                    let expected = match indexed_asset_key(
                        &{
                            let mut record = [0; 64];
                            record[..2].copy_from_slice(&418u16.to_le_bytes());
                            record[24] = 1;
                            record
                        },
                        &[[!base, 0], [base, 0]],
                        &tokens,
                        &sides,
                    ) {
                        Ok(_) => BatchError::Scalar(Stop::TokenIndex),
                        Err(e) => BatchError::Lookup(e),
                    };
                    assert_eq!(stop, expected);
                }
                other => panic!("{other:?}"),
            }
        }
    }
}
