use handoff::timer::*;
use std::{
    collections::VecDeque,
    io::{self, BufRead},
};

#[repr(C)]
struct Row(u64, Clock);

#[unsafe(no_mangle)]
#[inline(never)]
fn locate(rows: &VecDeque<Row>, key: &u64) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.0.cmp(key))
}

fn main() {
    assert_eq!(size_of::<Row>(), 24);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let [tree, n, cap, head, key]: [usize; 5] = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let mut slots = vec![[0xa5; 24]; cap];
        let mut rows = VecDeque::with_capacity(cap);
        for _ in 0..head {
            rows.push_back(Row(0, Clock(0, 0, 0)));
            rows.pop_front();
        }
        for i in 0..n {
            let k = (i * 2 + 1) as u64;
            let slot = &mut slots[(head + i) % cap];
            slot[..8].copy_from_slice(&k.to_le_bytes());
            slot[8..12].copy_from_slice(&20i32.to_le_bytes());
            slot[12..16].copy_from_slice(&(i as u32).to_le_bytes());
            slot[16..20].copy_from_slice(&1u32.to_le_bytes());
            rows.push_back(Row(k, Clock(20, i as u32, 1)));
        }
        let mut map = if tree == 1 {
            PendingStorage::Tree(rows.iter().map(|r| (r.0, r.1)).collect())
        } else {
            PendingStorage::Ring {
                slots,
                head,
                len: n,
            }
        };
        let k = key as u64;
        let new = Clock(20, 81, 9);
        let old = match locate(&rows, &k) {
            Ok(i) => Some(std::mem::replace(&mut rows[i].1, new)),
            Err(i) => {
                rows.insert(i, Row(k, new));
                None
            }
        };
        assert_eq!(map.upsert(k, new), Some(old));
        match map {
            PendingStorage::Tree(t) => {
                assert!(t.into_iter().eq(rows.iter().map(|r| (r.0, r.1))));
                println!("tree {}", rows.len());
            }
            PendingStorage::Ring { slots, head, len } => {
                assert_eq!(rows.len(), len);
                for (i, Row(h, Clock(d, s, f))) in rows.into_iter().enumerate() {
                    let slot = &slots[(head + i) % slots.len()];
                    assert_eq!(slot[..8], h.to_le_bytes());
                    assert_eq!(slot[8..12], d.to_le_bytes());
                    assert_eq!(slot[12..16], s.to_le_bytes());
                    assert_eq!(slot[16..20], f.to_le_bytes());
                    if tree == 0 && (h != k || old.is_some()) {
                        assert_eq!(slot[20..], [0xa5; 4]);
                    }
                }
                println!("ring {} {head} {len}", slots.len());
            }
        }
    }
}
