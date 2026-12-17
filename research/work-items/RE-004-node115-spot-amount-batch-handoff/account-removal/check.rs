use node115_spot_scalar_conversions::*;
use std::io::{self, Read, Write};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut data = &input[..];
    let mut out = io::BufWriter::new(io::stdout().lock());
    while !data.is_empty() {
        let [tree, n, shift, query] = data.split_off(..4).unwrap() else {
            unreachable!()
        };
        let account: [u8; 20] = data.split_off(..20).unwrap().try_into().unwrap();
        let mut entries = (0..*n).map(|_| {
            let key: [u8; 20] = data.split_off(..20).unwrap().try_into().unwrap();
            let [kind, count] = *data.split_off(..2).unwrap() else {
                unreachable!()
            };
            let values = (0..count).map(|id| {
                let v: [u8; 104] = data.split_off(..104).unwrap().try_into().unwrap();
                (id as u64, v)
            });
            (
                key,
                if kind == 1 {
                    SideTwoStore::Tree(values.collect())
                } else {
                    SideTwoStore::Ring(values.collect())
                },
            )
        });
        let mut accounts = if *tree == 1 {
            SideTwoAccounts::Tree(entries.collect())
        } else {
            let mut rows = std::collections::VecDeque::with_capacity(*n as usize + 1);
            for _ in 0..*shift {
                rows.push_back(([0; 20], SideTwoStore::Ring(Default::default())));
            }
            rows.extend(entries.by_ref().take((*n - *shift) as usize));
            rows.drain(..*shift as usize);
            rows.extend(entries);
            SideTwoAccounts::Ring(rows)
        };
        match accounts.remove_quantity(account, *query as u64) {
            Err(code) => out.write_all(&code.to_le_bytes()).unwrap(),
            Ok(r) => {
                out.write_all(&[0, r.cleanup_account as u8]).unwrap();
                out.write_all(&r.value).unwrap();
            }
        }
        let (kind, rows) = match accounts {
            SideTwoAccounts::Ring(r) => (0, r),
            SideTwoAccounts::Tree(t) => (1, t.into_iter().collect()),
        };
        out.write_all(&[kind, rows.len() as u8]).unwrap();
        for (addr, inner) in rows {
            out.write_all(&addr).unwrap();
            let (kind, values) = match inner {
                SideTwoStore::Ring(r) => (0, r),
                SideTwoStore::Tree(t) => (1, t.into_iter().collect()),
            };
            out.write_all(&[kind, values.len() as u8]).unwrap();
            for (key, value) in values {
                out.write_all(&key.to_le_bytes()).unwrap();
                out.write_all(&value).unwrap();
            }
        }
    }
}
