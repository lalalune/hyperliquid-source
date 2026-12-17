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
    for rank in 0..=64 {
        let mut ring = VecDeque::with_capacity(64);
        for _ in 0..rank % 64 {
            ring.push_back((Key(0), 0.0));
            ring.pop_front();
        }
        for i in 0..64 {
            let k = 2 * i + 1;
            ring.push_back((Key(k), f64::from_bits(0x7ff8000000000000 | k)));
        }
        let mut rates = L1Map::Small(ring);
        assert_eq!(rates.insert(Key(rank * 2), -0.0), None);
        assert!(rates.is_large());
        for query in (0..=128).chain([u64::MAX]) {
            TRACE.with_borrow_mut(Vec::clear);
            let bits = rates.get(&Key(query)).map_or(-1, |v| v.to_bits() as i128);
            print!("{rank} {query} {bits}");
            TRACE.with_borrow(|v| {
                for k in v {
                    print!(" {k}");
                }
            });
            println!();
        }
    }
}
