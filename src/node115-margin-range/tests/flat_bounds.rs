//! RE-007 #3916, node #115 0x3cd80d0. Check physical identity as well as values.
use node115_margin_range::Ring;
use std::ops::{Bound::*, RangeBounds};

#[test]
fn flat_bounds() {
    let keys = [0, 1, 1, 1, 1 << 63, u64::MAX, u64::MAX];
    let mut bounds = vec![Unbounded];
    for k in [0, 1, 2, (1 << 63) - 1, 1 << 63, u64::MAX - 1, u64::MAX] {
        bounds.extend([Included(k), Excluded(k)]);
    }
    let mut counts = [0usize; 4];
    for cap in 0..=keys.len() {
        for head in 0..cap.max(1) {
            for live in 0..=cap {
                let mut rows = vec![[0x55; 40]; cap];
                for (i, key) in keys[..live].iter().enumerate() {
                    let row = &mut rows[(head + i) % cap];
                    row[..8].copy_from_slice(&key.to_le_bytes());
                    row[24..32].copy_from_slice(&(i as u64).to_le_bytes());
                    row[32] = i as u8;
                }
                let ring = Ring::new(&rows, head, live).unwrap();
                for &lo in &bounds {
                    for &hi in &bounds {
                        let pair = (lo, hi);
                        let result = ring.range(lo, hi);
                        // 0x3cd810a requires strict order for two exclusions.
                        let rejected = match pair {
                            (Unbounded, _) | (_, Unbounded) => false,
                            (Excluded(a), Excluded(b)) => a >= b,
                            (Included(a) | Excluded(a), Included(b) | Excluded(b)) => a > b,
                        };
                        if rejected {
                            assert!(result.is_none(), "{pair:?}");
                            counts[0] += 1;
                            continue;
                        }
                        let view = result.unwrap();
                        let hits: Vec<_> = (0..live).filter(|&i| pair.contains(&keys[i])).collect();
                        assert_eq!(view.included_count, hits.len(), "{pair:?}");
                        let begin = hits.first().map_or(0, |i| (head + i) % cap);
                        let split = hits.len().min(cap - begin);
                        assert_eq!(view.first.as_ptr(), rows[begin..].as_ptr());
                        assert_eq!(view.second.as_ptr(), rows.as_ptr());
                        assert_eq!(view.first.len(), split);
                        assert_eq!(view.second.len(), hits.len() - split);
                        if let Some(&i) = hits.last() {
                            let s = view.selected.unwrap();
                            let p = (head + i) % cap;
                            assert_eq!((s.logical_index, s.physical_index), (i, p));
                            assert!(std::ptr::eq(s.row, &rows[p]));
                            assert_eq!((s.key, s.offset, s.divisor), (keys[i], i as u64, i as u8));
                            counts[2 + usize::from(split < hits.len())] += 1;
                        } else {
                            assert!(view.selected.is_none());
                            counts[1] += 1;
                        }
                    }
                }
            }
        }
    }
    println!("rejected/empty/contiguous/split {counts:?}");
}
