#[allow(dead_code)]
#[path = "../../../../src/node115-u256-decimal-scale/src/lib.rs"]
mod scale;
use scale::{DatedRow, Publications, ScaledRow};
use std::collections::VecDeque;

fn entry(date: i32) -> DatedRow {
    let x = date as u64;
    DatedRow {
        date,
        row: ScaledRow {
            amount: x,
            forwarded: !x,
            adjusted: x.rotate_left(32),
            flag: (x & 1) as u8,
        },
    }
}

fn main() {
    assert_eq!((size_of::<DatedRow>(), align_of::<DatedRow>()), (40, 8));
    let mut counts = [0; 4];
    for n in 0usize..64 {
        for head in 0..n.max(1) {
            for at in 0..=n {
                let mut ring = VecDeque::with_capacity(n);
                for _ in 0..head {
                    ring.push_back(entry(0));
                    ring.pop_front();
                }
                let mut expected: Vec<_> = (0..n).map(|i| entry(2 * i as i32 - 64)).collect();
                for &e in &expected {
                    ring.push_back(e);
                }
                assert_eq!((ring.capacity(), ring.as_slices().1.len()), (n, head));
                let mut map = Publications::Ring(ring);
                let e = entry(2 * at as i32 - 65);
                expected.insert(at, e);
                assert_eq!(map.publish(e.date as u32, e.row), None);
                let Publications::Ring(out) = map else {
                    panic!()
                };
                let cap = (2 * n).max(4);
                let first = n - head;
                let grown = if head == 0 {
                    counts[0] += 1;
                    0
                } else if first <= head {
                    counts[1 + usize::from(first == head)] += 1;
                    cap - first
                } else {
                    counts[3] += 1;
                    head
                };
                let start = (grown + cap - usize::from(at <= n - at)) % cap;
                assert_eq!(out.capacity(), cap);
                assert_eq!(out.as_slices(), expected.split_at((cap - start).min(n + 1)));
            }
        }
    }
    println!(
        "full rings {} [contiguous, move first shorter, move first tie, copy second] {counts:?}",
        counts.iter().sum::<usize>()
    );
}
