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
    let mut journal = BatchJournal::default();
    let decimals = [Decimals {
        field_48: 1,
        field_49: 3,
    }];
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        journal.sequence = v[0];
        let mut record = [0; 64];
        record[..2].copy_from_slice(&(v[1] as u16).to_le_bytes());
        record[16] = v[2] as u8;
        for (i, x) in [8, 32, 48, 56].into_iter().zip(&v[3..7]) {
            record[i..i + 8].copy_from_slice(&x.to_le_bytes());
        }
        record[40..48].copy_from_slice(&120f64.to_le_bytes());
        let clock = std::array::from_fn(|i| v[i + 7] as u32);
        let context = std::array::from_fn(|i| v[i + 10] as u8);
        let n = journal.entries.len();
        let dec = if v[30] == 0 { &decimals[..] } else { &[] };
        let result = journal.append(&record, &[[0, 0]], dec, &empty(), &empty(), clock, context);
        print!("{} {} ", journal.sequence, journal.entries.len());
        match result {
            Ok(Some(index)) => {
                assert_eq!(n, index);
                let e = &journal.entries[index];
                assert_eq!(e.output.key, "PURR/USDC");
                let mut dst = [0xa5; 712];
                e.write_fields(&mut dst);
                for b in dst {
                    print!("{b:02x}")
                }
                println!();
            }
            Ok(None) => println!("skip"),
            Err(BatchError::Scalar(node115_spot_scalar_conversions::Stop::TokenIndex)) => {
                println!("stop")
            }
            _ => panic!(),
        }
    }
}
