#[allow(dead_code)]
#[path = "../../../../src/node115-u256-decimal-scale/src/lib.rs"]
mod scale;
use scale::{DatedRow, Publications::*, ScaledRow};
use std::collections::VecDeque;
fn value(i: u64) -> ScaledRow {
    ScaledRow {
        amount: i,
        forwarded: 0x7ff8000000000000 | i,
        adjusted: !i,
        flag: (i & 1) as u8,
    }
}
fn main() {
    assert_eq!(size_of::<DatedRow>(), 40);
    assert_eq!(std::mem::offset_of!(DatedRow, row), 8);
    assert_eq!(std::mem::offset_of!(ScaledRow, flag), 24);
    for n in [0, 1, 2, 30, 31, 32, 33, 63, 64, 65, 90] {
        let entries: Vec<_> = (0..n)
            .map(|i| DatedRow {
                date: i * 2 - n,
                row: value(i as u64),
            })
            .collect();
        for kind in 0..3 {
            for key in (-n - 1..=n + 1).chain([i32::MIN, i32::MAX]) {
                let mut map = if kind == 2 {
                    Tree(entries.iter().map(|e| (e.date, e.row)).collect())
                } else {
                    let mut q = VecDeque::with_capacity(n as usize + 3);
                    if kind == 1 && n > 1 {
                        let shift = q.capacity() - n as usize / 2;
                        q.resize(shift, entries[0]);
                        for _ in 0..shift {
                            q.pop_front();
                        }
                    }
                    q.extend(entries.iter().copied());
                    if kind == 1 && n > 1 {
                        assert!(!q.as_slices().1.is_empty());
                    }
                    Ring(q)
                };
                let old = map.publish(key as u32, value(999));
                let (tree, out): (_, Vec<_>) = match map {
                    Ring(q) => (false, q.into_iter().map(|e| (e.date, e.row)).collect()),
                    Tree(m) => (true, m.into_iter().collect()),
                };
                print!("{n} {kind} {key} {}", tree as u8);
                for row in old.into_iter().chain(out.iter().map(|e| e.1)) {
                    assert_eq!(row, value(row.amount));
                }
                print!(" {}", old.map_or(-1, |r| r.amount as i32));
                for (d, r) in out {
                    print!(" {d} {}", r.amount);
                }
                println!();
            }
        }
    }
}
