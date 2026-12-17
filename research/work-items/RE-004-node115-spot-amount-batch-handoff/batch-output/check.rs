use node115_spot_scalar_conversions::{Decimals, indexed::*};
use std::io::{self, BufRead};

fn empty<const N: usize>() -> LinkTable<'static, N> {
    LinkTable {
        rows: &[],
        seeds: [0; 2],
        controls: &[],
        buckets: &[],
    }
}
fn main() {
    let mut record = [0; 64];
    record[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
    record[32] = 25;
    record[40..48].copy_from_slice(&120f64.to_le_bytes());
    record[8] = 4;
    let decimals = [Decimals {
        field_48: 1,
        field_49: 3,
    }];
    let mut tokens = empty();
    tokens.rows = &[[0, 7]];
    let mut sides = empty();
    sides.rows = &[[7, 9, 0]];
    let pairs = [[0, 0]];
    let mut broken = empty();
    broken.rows = &[[0, 0], [1, 1]];
    let run =
        |r: &[u8; 64], t: &LinkTable<2>| batch_output(r, &pairs, &[], t, &sides, [0; 3], [0; 20]);
    assert_eq!(
        run(&record, &broken),
        Err(BatchError::Lookup(LookupError::InvalidTable))
    );
    assert_eq!(
        run(&record, &tokens),
        Err(BatchError::Scalar(
            node115_spot_scalar_conversions::Stop::TokenIndex
        ))
    );
    assert_eq!(run(&[0; 64], &broken), Ok(None));
    for line in io::stdin().lock().lines() {
        let v: Vec<u32> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        record[56..59].copy_from_slice(&v[3].to_le_bytes()[..3]);
        let context = std::array::from_fn(|j| v[j + 4] as u8);
        let out = batch_output(
            &record,
            &pairs,
            &decimals,
            &tokens,
            &sides,
            v[..3].try_into().unwrap(),
            context,
        )
        .unwrap()
        .unwrap();
        assert_eq!(out.key, "#71");
        assert_eq!(out.scalars.amount, 2.5);
        assert_eq!(out.scalars.first_price, 0.04);
        for b in out
            .reserved
            .into_iter()
            .chain(out.scalars.interval.to_le_bytes())
            .chain(out.timestamp_ms.to_le_bytes())
            .chain(out.context)
            .chain(out.flags)
        {
            print!("{b:02x}");
        }
        println!();
    }
}
