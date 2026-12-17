use node115_spot_scalar_conversions::*;
use std::io::{self, BufRead, Write};

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let cap = fields.next().unwrap() as usize;
        let head = fields.next().unwrap() as usize;
        let key = fields.next().unwrap();
        let mut ring = SideTwoRing::with_capacity(cap);
        assert_eq!(ring.capacity(), cap);
        ring.resize(cap, (0, [0; 104]));
        for _ in 0..head {
            let item = ring.pop_front().unwrap();
            ring.push_back(item);
        }
        ring.truncate(fields.clone().count());
        for (i, (row, k)) in ring.iter_mut().zip(fields).enumerate() {
            *row = (k, [i as u8; 104]);
        }
        assert_eq!(ring.as_slices().0.len(), ring.len().min(cap - head));
        let pos = side_two_position(&ring, &key);
        let mut delta = [0u8; 648];
        delta[608] = 3;
        delta[616] = 5;
        let hit = accumulate_side_two_ring(&mut ring, key, &[delta]);
        assert_eq!(hit, pos.is_ok());
        out.write_all(&[u8::from(!hit), pos.unwrap_or_else(|i| i) as u8])
            .unwrap();
        for (k, v) in ring {
            out.write_all(&k.to_le_bytes()).unwrap();
            out.write_all(&v).unwrap();
        }
    }
}
