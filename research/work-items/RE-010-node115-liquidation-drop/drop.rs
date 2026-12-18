//! Layout witness for the owned part of a liquidation argument.
//! Field names and scalar types are hypotheses. Only the drop glue is compared.
use std::collections::{BTreeMap, VecDeque};

#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Key = [u8; 20];

pub enum Map {
    Small(VecDeque<(Key, u64)>),
    Large(BTreeMap<Key, u64>),
}

// Drop order follows declaration order. rustc places the vector first in memory.
pub struct State {
    pub rows: Map,
    pub keys: Vec<Key>,
}

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<State> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn projection() {
        assert_eq!(offset_of!(State, keys), 0);
        assert_eq!(offset_of!(State, rows), 24);
        assert_eq!(size_of::<State>(), 56);
        assert_eq!(size_of::<Key>(), 20);
        assert_eq!(size_of::<(Key, u64)>(), 32);
        assert_eq!(size_of::<Map>(), 32);
    }

    #[test]
    fn representations() {
        for count in [0, 1, 12] {
            let keys: Vec<_> = (0..count).map(|i| [i; 20]).collect();
            let rows = || keys.iter().map(|&k| (k, u64::from(k[0])));
            for map in [Map::Small(rows().collect()), Map::Large(rows().collect())] {
                let state = State {
                    rows: map,
                    keys: keys.clone(),
                };
                let n = match &state.rows {
                    Map::Small(q) => q.len(),
                    Map::Large(t) => t.len(),
                };
                assert_eq!(n, state.keys.len());
                drop(state);
            }
        }
    }
}
