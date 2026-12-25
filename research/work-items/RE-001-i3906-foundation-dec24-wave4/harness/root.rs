//! 0x2cad330: insert into a bounded, insertion-ordered set of 32-byte keys. MIT.
//! `insert` is the method of RE-012-node115-consensus-recent-insert with `()` as the value. Only the
//! loop in `trim` differs. Compiled, never run.
use std::{collections::VecDeque, hint::black_box};
use up::l1_map::{Entry, L1Map};
mod jem;
#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

pub struct Recent<K, V> {
    keys: VecDeque<K>,
    map: L1Map<K, V>,
    limit: usize,
}
impl<K: Ord + Clone, V> Recent<K, V> {
    #[track_caller]
    pub fn insert(&mut self, k: K, v: V) {
        let fresh = match self.map.entry(k.clone()) {
            Entry::Occupied(e) => {
                *e.into_mut() = v;
                false
            }
            Entry::Vacant(e) => {
                e.insert(v);
                true
            }
        };
        if fresh {
            self.keys.push_back(k);
            self.trim();
        } else {
            self.trim();
        }
    }

    fn trim(&mut self) {
        while self.keys.len() > self.limit {
            let Some(k) = self.keys.pop_front() else { break };
            self.map.remove(&k);
        }
    }
}

type Set = Recent<up::Hash, ()>;
type Map = L1Map<up::Hash, ()>;
/// Other users of `entry` and `remove`, as in the node. They keep both out of line.
static ENTRY: for<'a> fn(&'a mut Map, up::Hash) -> Entry<'a, up::Hash, ()> = Map::entry;
static REMOVE: fn(&mut Map, &up::Hash) -> Option<()> = Map::remove;
#[inline(never)]
fn drive(set: &mut Set, key: up::Hash) {
    set.insert(key, ())
}
#[unsafe(no_mangle)]
pub fn keep() {
    black_box(&ENTRY);
    black_box(&REMOVE);
    black_box(drive as fn(&mut Set, up::Hash));
}
