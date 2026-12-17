#[allow(dead_code)]
#[path = "../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{cell::RefCell, cmp::Ordering, collections::VecDeque};

thread_local! {
    static TRACE: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

#[derive(Eq, PartialEq)]
struct Key(u64);

impl Ord for Key {
    fn cmp(&self, other: &Self) -> Ordering {
        TRACE.with_borrow_mut(|v| v.push(other.0));
        self.0.cmp(&other.0)
    }
}
impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn main() {
    for edge in 0..12 {
        let mut ring = VecDeque::with_capacity(64);
        for _ in 0..31 {
            ring.push_back((Key(0), 0.0));
            ring.pop_front();
        }
        let payload = |k| f64::from_bits(0x7ff8000000000000 | k);
        for k in (1..=64).map(|i| 64 * i) {
            ring.push_back((Key(k), payload(k)));
        }
        let mut rates = L1Map::Small(ring);
        for k in (65..=112).map(|i| 64 * i) {
            assert_eq!(rates.insert(Key(k), payload(k)), None);
        }
        let lower = [0, 12, 24, 36, 48, 59, 66, 73, 80, 87, 94, 101];
        for pair in lower.windows(2) {
            for j in 1..=12 - (pair[1] - pair[0]) {
                let k = pair[0] * 64 + j;
                assert_eq!(rates.insert(Key(k), payload(k)), None);
            }
        }
        let k = lower[edge] * 64 + 32;
        assert_eq!(rates.insert(Key(k), -0.0), None);
        for q in (0..=112)
            .flat_map(|i| [0, 1, 2, 3, 4, 5, 32, 63].map(|j| 64 * i + j))
            .chain([u64::MAX])
        {
            TRACE.with_borrow_mut(Vec::clear);
            let bits = rates.get(&Key(q)).map_or(-1, |v| v.to_bits() as i128);
            print!("{edge} {q} {bits}");
            TRACE.with_borrow(|v| {
                for k in v {
                    print!(" {k}")
                }
            });
            println!();
        }
    }
}
