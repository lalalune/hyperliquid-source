// SPDX-License-Identifier: MIT
//! Adapt the reconstructed recorder to the licensed L1Map insertion implementation.
#![forbid(unsafe_code)]

#[path = "../../../research/work-items/RE-001-node115-foundation-l1map-insert-inlined/src/l1_map/mod.rs"]
pub mod l1_map;
#[path = "../../../src/node115-overflow-event/src/overflow_event.rs"]
pub mod overflow_event;

mod adaptive_map {
    pub use super::l1_map::L1Map as AdaptiveMap;

    impl<K: Ord, V> AdaptiveMap<K, V> {
        pub fn new() -> Self {
            Self::Small(std::collections::VecDeque::new())
        }

        pub fn get(&self, k: &K) -> Option<&V> {
            match self {
                Self::Small(q) => q
                    .binary_search_by(|entry| entry.0.cmp(k))
                    .ok()
                    .map(|i| &q[i].1),
                Self::Large(b) => b.get(k),
            }
        }
    }
}
