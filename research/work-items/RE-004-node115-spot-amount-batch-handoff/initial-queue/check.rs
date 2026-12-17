use node115_spot_scalar_conversions::{Decimals, indexed::*};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let mut record = [0; 64];
        record[..2].copy_from_slice(&(v[13] as u16).to_le_bytes());
        record[16] = v[14] as u8;
        for (dst, x) in record[24..].chunks_exact_mut(8).zip(&v[1..6]) {
            dst.copy_from_slice(&x.to_le_bytes());
        }
        let clock = [v[15] as u32, v[16] as u32, v[17] as u32];
        let deadline = std::array::from_fn(|i| (v[18] + i as u64) as u8);
        let account = std::array::from_fn(|i| (v[18] + 2 * i as u64) as u8);
        let start = SideTwoStart {
            sequence: v[19],
            clock,
            deadline,
            account,
        };
        let pairs = [[v[9], v[10]]];
        let decimals = [
            Decimals {
                field_48: v[11] as u8,
                field_49: 0,
            },
            Decimals {
                field_48: 0,
                field_49: v[12] as u8,
            },
        ];
        let links = LinkTable {
            rows: &[[v[9], v[20]]],
            seeds: [0; 2],
            controls: &[],
            buckets: &[],
        };
        let sides = LinkTable {
            rows: &[[v[20], !v[9], v[9]]],
            seeds: [0; 2],
            controls: &[],
            buckets: &[],
        };
        let mut entries = vec![];
        let mut heap = vec![[0; 40]];
        let result = start.apply(
            &record,
            &pairs,
            &decimals,
            (&links, &sides),
            &mut entries,
            &mut heap,
        );
        let hit = matches!(result, Ok(Some(_)));
        assert_eq!(entries.len(), hit as usize);
        assert_eq!(heap.len(), 1 + hit as usize);
        match result {
            Ok(Some(value)) => {
                let mut slot = [0xa5; 712];
                entries[0].write_fields(&mut slot);
                print!("{} ", entries[0].asset());
                for byte in value.iter().chain(heap.iter().flatten()).chain(&slot) {
                    print!("{byte:02x}")
                }
                println!();
            }
            Ok(None) => println!("skip"),
            Err(BatchError::Scalar(e)) => println!("{e:?}"),
            Err(BatchError::Lookup(e)) => println!("{e:?}"),
        }
    }
}
