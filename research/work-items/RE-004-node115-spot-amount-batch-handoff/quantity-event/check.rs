use node115_spot_scalar_conversions::*;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let mut value = [0; 104];
        for (chunk, x) in value.chunks_exact_mut(8).zip(&v[..8]) {
            chunk.copy_from_slice(&x.to_le_bytes());
        }
        let pairs = [[v[8], v[9]]];
        let tokens = [
            Decimals {
                field_48: v[10] as u8,
                field_49: 0,
            },
            Decimals {
                field_48: 0,
                field_49: v[11] as u8,
            },
        ];
        let mut row = [0; 648];
        row[608..616].copy_from_slice(&v[12].to_le_bytes());
        row[616..624].copy_from_slice(&v[13].to_le_bytes());
        let mut other = [255; 104];
        other[0] = 1;
        let entries = [(1, other), (2, value), (3, other)];
        let mut stores = [
            SideTwoStore::Ring(entries.into_iter().collect()),
            SideTwoStore::Tree(entries.into_iter().collect()),
        ];
        for store in &mut stores {
            let mut apply = |tag, word, rows: &[[u8; 648]]| {
                store.event_quantities(v[14], tag, word, rows, &pairs, &tokens)
            };
            let first = apply(418, 0, &[row]).unwrap();
            assert_eq!(
                first,
                if v[14] == 2 {
                    QuantityEffect::Accumulated
                } else {
                    QuantityEffect::Missing
                }
            );
            let result = apply(v[15] as u16, v[16], &[]);
            match result {
                Err(e) => println!("{e:?}"),
                Ok(QuantityEffect::Converted(x)) => println!(
                    "{} {} {} {} {} {}",
                    u8::from(x.price.is_some()),
                    x.price.unwrap_or_default().to_bits(),
                    x.amount.to_bits(),
                    x.additional_amount.to_bits(),
                    x.fixed_eight.to_bits(),
                    x.interval
                ),
                Ok(outcome) => println!("{outcome:?}"),
            }
            assert_eq!(*store.selected(1).unwrap(), other);
            assert_eq!(*store.selected(3).unwrap(), other);
        }
    }
}
