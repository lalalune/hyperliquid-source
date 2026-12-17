use node115_spot_scalar_conversions::{indexed::*, *};
use std::io::{self, BufRead, Write};

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut lines = io::stdin().lock().lines();
    while let Some(header) = lines.next() {
        let mut batch = SideTwoLedger {
            sequence: header.unwrap().parse().unwrap(),
            accounts: SideTwoAccounts::Ring(Default::default()),
            entries: vec![],
            heap: vec![],
        };
        for _ in 0..96 {
            let v: Vec<u64> = lines
                .next()
                .unwrap()
                .unwrap()
                .split_whitespace()
                .map(|w| w.parse().unwrap())
                .collect();
            let mut record = [0; 64];
            record[..2].copy_from_slice(&(v[13] as u16).to_le_bytes());
            record[16] = v[14] as u8;
            for (buf, w) in record[24..].chunks_exact_mut(8).zip(&v[1..6]) {
                buf.copy_from_slice(&w.to_le_bytes());
            }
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
                rows: &[[v[9], 42]],
                seeds: [0; 2],
                controls: &[],
                buckets: &[],
            };
            let sides = LinkTable {
                rows: &[[42, !v[9], v[9]]],
                seeds: [0; 2],
                controls: &[],
                buckets: &[],
            };
            let account: [u8; 20] = std::array::from_fn(|i| v[18 + i] as u8);
            let result = batch.submit(
                account,
                &record,
                &[[v[9], v[10]]],
                &decimals,
                (&links, &sides),
                [v[15] as u32, v[16] as u32, v[17] as u32],
            );
            out.write_all(&batch.sequence.to_le_bytes()).unwrap();
            match result {
                Ok(Some(seq)) => {
                    out.write_all(&[1]).unwrap();
                    out.write_all(&seq.to_le_bytes()).unwrap();
                    let mut slot = [165; 712];
                    let entry = batch.entries.last().unwrap();
                    assert_eq!(entry.asset(), "#421");
                    entry.write_fields(&mut slot);
                    out.write_all(&slot).unwrap();
                }
                Ok(None) => out.write_all(&[0]).unwrap(),
                Err(BatchError::Lookup(LookupError::PairIndex)) => out.write_all(&[2]).unwrap(),
                other => panic!("{other:?}"),
            }
            out.write_all(&[batch.entries.len() as u8, batch.heap.len() as u8])
                .unwrap();
            for item in &batch.heap {
                out.write_all(item).unwrap();
            }
        }
        let (kind, accounts) = match batch.accounts {
            SideTwoAccounts::Ring(r) => (0, r),
            SideTwoAccounts::Tree(t) => (1, t.into_iter().collect()),
        };
        out.write_all(&[kind, accounts.len() as u8]).unwrap();
        for (address, store) in accounts {
            out.write_all(&address).unwrap();
            let (kind, rows) = match store {
                SideTwoStore::Ring(r) => (0, r),
                SideTwoStore::Tree(t) => (1, t.into_iter().collect::<SideTwoRing>()),
            };
            out.write_all(&[kind, rows.len() as u8]).unwrap();
            for (key, value) in rows {
                out.write_all(&key.to_le_bytes()).unwrap();
                out.write_all(&value).unwrap();
            }
        }
    }
}
