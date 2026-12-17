use node115_spot_scalar_conversions::*;
use std::io::{self, BufRead, Write};

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let key = fields.next().unwrap();
        let mut rows = [[0; 648]; 2];
        for row in &mut rows {
            for field in row[600..624].chunks_exact_mut(8) {
                field.copy_from_slice(&fields.next().unwrap().to_le_bytes());
            }
        }
        let mut ring = SideTwoRing::new();
        for (i, k) in fields.enumerate() {
            ring.push_back((k, [i as u8; 104]));
        }
        let mut tree = SideTwoStore::Tree(ring.iter().copied().collect());
        let mut deque = SideTwoStore::Ring(ring);
        let hit = tree.accumulate(key, &rows);
        assert_eq!(hit, deque.accumulate(key, &rows));
        let (SideTwoStore::Tree(t), SideTwoStore::Ring(r)) = (tree, deque) else {
            unreachable!()
        };
        assert!(t.into_iter().eq(r.iter().copied()));
        out.write_all(&[hit as u8]).unwrap();
        for (k, v) in r {
            out.write_all(&k.to_le_bytes()).unwrap();
            out.write_all(&v).unwrap();
        }
    }
}
