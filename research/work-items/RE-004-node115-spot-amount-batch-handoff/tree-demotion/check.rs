use node115_spot_scalar_conversions::*;
use std::io::{self, Read, Write};

fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut input = bytes.as_slice();
    let mut out = io::BufWriter::new(io::stdout().lock());
    while !input.is_empty() {
        let n = input[0] as usize;
        let scheduled = input[1] != 0;
        let key = u64::from_le_bytes(input[2..10].try_into().unwrap());
        let mut store = SideTwoStore::Tree(
            input[10..10 + n * 112]
                .chunks_exact(112)
                .map(|r| {
                    (
                        u64::from_le_bytes(r[..8].try_into().unwrap()),
                        r[8..].try_into().unwrap(),
                    )
                })
                .collect(),
        );
        input = &input[10 + n * 112..];
        let result = if scheduled {
            let mut heap = vec![];
            let event = SideTwoEvent {
                account: [0; 20],
                key,
                tag: 200,
                word: 0,
                rows: &[],
            };
            let (effect, next) = store
                .schedule_quantities(event, &[], &[], [[1; 12]; 3], &mut heap)
                .unwrap();
            assert_eq!(effect, QuantityEffect::Bypassed);
            assert!(heap.is_empty());
            let QuantityContinuation::TreeRemoval(result) = next else {
                panic!()
            };
            result
        } else {
            store.remove_quantity(key)
        };
        match result {
            Ok(r) => {
                out.write_all(&[r.cleanup_account as u8]).unwrap();
                out.write_all(&r.value).unwrap();
            }
            Err(e) => {
                assert_eq!(e, 212);
                out.write_all(&[212]).unwrap();
            }
        }
        let rows: Vec<_> = match store {
            SideTwoStore::Tree(t) => {
                out.write_all(&[1]).unwrap();
                t.into_iter().collect()
            }
            SideTwoStore::Ring(r) => {
                out.write_all(&[0]).unwrap();
                assert!(r.as_slices().1.is_empty());
                r.into()
            }
        };
        out.write_all(&[rows.len() as u8]).unwrap();
        for (k, v) in rows {
            out.write_all(&k.to_le_bytes()).unwrap();
            out.write_all(&v).unwrap();
        }
    }
}
