// Recent<K, V>: a bounded insertion-ordered cache over the node L1Map (consensus).
// Node #115 instances: Recent::insert 0x2cacdb0 (K = u64, V = [u64; 4]; called with
// Location node/src/consensus/mempool.rs:826:44) and 0x2cad590 (K = u64, V = [u32; 3];
// node/src/consensus/state.rs:682:39). Each bin crate builds one instance.
use std::collections::VecDeque;
use std::hint::black_box;
#[path = "l1_map.rs"]
mod l1_map;
use l1_map::{Entry, L1Map};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Recent<K, V> {
    keys: VecDeque<K>,
    map: L1Map<K, V>,
    limit: usize,
}

impl<K: Ord + Clone, V> Recent<K, V> {
    fn put(&mut self, k: K, v: V) -> bool {
        match self.map.entry(k) {
            Entry::Occupied(e) => {
                *e.into_mut() = v;
                false
            }
            Entry::Vacant(e) => {
                e.insert(v);
                true
            }
        }
    }

    #[track_caller]
    pub fn insert(&mut self, k: K, v: V) {
        if self.put(k.clone(), v) {
            self.keys.push_back(k);
            self.trim();
        } else {
            self.trim();
        }
    }

    fn trim(&mut self) {
        while self.keys.len() > self.limit {
            let k = self.keys.pop_front().unwrap();
            self.map.remove(&k);
        }
    }
}

// Build device: the probe roots. entry/remove keep their own users (as in the node, where
// other consensus code uses the same map types), and up::push instantiates
// VecDeque<u64>::grow in an upstream crate, which the node calls through the GOT.
macro_rules! inst {
    ($name:ident: $k:ty, $v:ty) => {
        #[allow(non_snake_case)]
        mod $name {
            use super::*;
            static ENTRY: for<'a> fn(&'a mut L1Map<$k, $v>, $k) -> Entry<'a, $k, $v> = L1Map::entry;
            static REMOVE: fn(&mut L1Map<$k, $v>, &$k) -> Option<$v> = L1Map::remove;
            #[inline(never)]
            fn drive(r: &mut Recent<$k, $v>, k: $k, v: $v) {
                r.insert(k, v)
            }
            pub(super) fn keep() {
                black_box(&ENTRY);
                black_box(&REMOVE);
                black_box(drive as fn(&mut Recent<$k, $v>, $k, $v));
            }
        }
    };
}
