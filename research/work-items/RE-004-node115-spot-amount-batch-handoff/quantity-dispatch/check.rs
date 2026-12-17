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
        for (i, w) in [8, 16, 48, 56, 64].into_iter().zip(&v) {
            value[i..i + 8].copy_from_slice(&w.to_le_bytes());
        }
        let time = |i: usize| {
            let mut t = [0; 12];
            for (dst, &x) in t.chunks_exact_mut(4).zip(&v[i..i + 3]) {
                dst.copy_from_slice(&(x as u32).to_le_bytes());
            }
            t
        };
        let mut rows = vec![[0; 648]; v[14] as usize];
        for (row, fields) in rows.iter_mut().zip(v[15..].chunks_exact(3)) {
            for (dst, x) in row[600..624].chunks_exact_mut(8).zip(fields) {
                dst.copy_from_slice(&x.to_le_bytes());
            }
        }
        let other = [0xaa; 104];
        let entries = [(1, other), (2, value), (3, other)];
        let mut ring = SideTwoRing::with_capacity(4);
        ring.extend([(0, other); 3]);
        ring.push_back(entries[0]);
        ring.drain(..3);
        ring.extend(entries[1..].iter().copied());
        assert!(!ring.as_slices().1.is_empty());
        for mut store in [
            SideTwoStore::Ring(ring),
            SideTwoStore::Tree(entries.into_iter().collect()),
        ] {
            let event = SideTwoEvent {
                key: v[5],
                tag: v[6] as u16,
                word: v[7],
                rows: &rows,
                account: std::array::from_fn(|i| i as u8 + 57),
            };
            let (effect, action) = store
                .dispatch_quantities(
                    event,
                    &[[0, 0]],
                    &[Decimals {
                        field_48: 0,
                        field_49: 0,
                    }],
                    time(8),
                    time(11),
                    [99; 12],
                )
                .unwrap();
            let route = match effect {
                QuantityEffect::Missing => 0,
                QuantityEffect::Accumulated => 1,
                QuantityEffect::Bypassed => 2,
                QuantityEffect::Converted(_) => 3,
            };
            print!("{route}");
            for byte in store.selected(2).unwrap().iter() {
                print!("{byte:02x}");
            }
            let payload = match action {
                None => vec![],
                Some(SideTwoAction::Signal(x)) => x.to_le_bytes().to_vec(),
                Some(SideTwoAction::Queue(x)) => x.to_vec(),
            };
            for byte in payload {
                print!("{byte:02x}");
            }
            println!();
            for k in [1, 3] {
                assert_eq!(*store.selected(k).unwrap(), other);
            }
        }
    }
}
