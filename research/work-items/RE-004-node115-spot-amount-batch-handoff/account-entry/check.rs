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
        let mut entries = (0..*n).map(|i| {
            let key: [u8; 20] = data.split_off(..20).unwrap().try_into().unwrap();
            let value: [u8; 104] = data.split_off(..104).unwrap().try_into().unwrap();
            let inner = if i % 2 == 0 {
                SideTwoStore::Ring([(7, value)].into())
            } else {
                SideTwoStore::Tree([(7, value)].into())
            };
            (key, inner)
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
        let mut row = [0; 648];
        row[608] = 3;
        row[616] = 5;
        let event = SideTwoEvent {
            account,
            key: *query as u64,
            tag: 418,
            word: 0,
            rows: &[row],
        };
        let (effect, action) = accounts
            .dispatch_quantities(event, &[], &[], [11; 12], [0; 12], [99; 12])
            .unwrap();
        match (effect, action) {
            (QuantityEffect::Missing, None) => out.write_all(&[0]).unwrap(),
            (QuantityEffect::Accumulated, Some(SideTwoAction::Queue(q))) => {
                out.write_all(&[1]).unwrap();
                out.write_all(&q).unwrap();
            }
            (QuantityEffect::Accumulated, Some(SideTwoAction::Signal(s))) => {
                out.write_all(&[2]).unwrap();
                out.write_all(&s.to_le_bytes()).unwrap();
            }
            other => panic!("{other:?}"),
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
