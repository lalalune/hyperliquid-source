use node115_spot_scalar_conversions::*;
use std::io::{self, BufRead, Write};

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let fields: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let (cap, head) = (fields[1] as usize, fields[2] as usize);
        let mut rows = SideTwoRing::with_capacity(cap);
        rows.resize(cap, (0, [0; 104]));
        for _ in 0..head {
            let row = rows.pop_front().unwrap();
            rows.push_back(row);
        }
        rows.truncate(fields.len() - 6);
        for (i, (row, &key)) in rows.iter_mut().zip(&fields[6..]).enumerate() {
            *row = (key, [i as u8 + 3; 104]);
            if i as u64 == fields[4] {
                row.1[34] = 2;
            }
        }
        assert_eq!(rows.as_slices().0.len(), rows.len().min(cap - head));
        let mut store = if fields[0] == 0 {
            SideTwoStore::Ring(rows)
        } else {
            SideTwoStore::Tree(rows.into_iter().collect())
        };
        store.store_quantity(
            fields[3],
            std::array::from_fn(|i| (fields[5] + i as u64) as u8),
        );
        let (tree, rows) = match store {
            SideTwoStore::Tree(t) => (1, t.into_iter().collect::<SideTwoRing>()),
            SideTwoStore::Ring(r) => (0, r),
        };
        out.write_all(&[tree, rows.len() as u8]).unwrap();
        for (k, v) in rows {
            out.write_all(&k.to_le_bytes()).unwrap();
            out.write_all(&v).unwrap();
        }
    }
}
