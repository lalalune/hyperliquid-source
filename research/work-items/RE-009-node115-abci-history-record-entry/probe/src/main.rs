// RE-009 #3923 probe for node #115 0x420b9c0 (Tracker<Entry>::record). MIT.
// All names are local. Layout and call shape come from the #115 ELF; see README.md.
// Inference: Entry = { a: Option<u64>, set: AddrSet (newtype over MapOrDeque<[u8;20], (NonZeroU64, NonZeroU64)>
// with a hand-written Clone), map: HeightMap (derived-Clone newtype over BTreeMap<u64, u64>) }.
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU64;

pub type Addr = [u8; 20];

pub mod map_or_deque {
    use std::collections::{BTreeMap, VecDeque};

    #[derive(Clone)]
    pub enum MapOrDeque<K, V> {
        Deque(VecDeque<(K, V)>),
        Map(BTreeMap<K, V>),
    }

    impl<K: Ord + Copy, V> MapOrDeque<K, V> {
        pub fn len(&self) -> usize {
            match self {
                MapOrDeque::Deque(d) => d.len(),
                MapOrDeque::Map(m) => m.len(),
            }
        }

        #[inline(never)]
        pub fn insert(&mut self, k: K, v: V) -> Option<V> {
            match self {
                MapOrDeque::Deque(d) => {
                    if let Some(e) = d.iter_mut().find(|e| e.0 == k) {
                        return Some(std::mem::replace(&mut e.1, v));
                    }
                    if d.len() >= 32 {
                        let m: BTreeMap<K, V> = std::mem::take(d).into_iter().collect();
                        *self = MapOrDeque::Map(m);
                        return self.insert(k, v);
                    }
                    d.push_back((k, v));
                    None
                }
                MapOrDeque::Map(m) => m.insert(k, v),
            }
        }

        #[inline(never)]
        pub fn pop_first(&mut self) -> Option<(K, V)> {
            match self {
                MapOrDeque::Deque(d) => d.pop_front(),
                MapOrDeque::Map(m) => m.pop_first(),
            }
        }
    }
}
use map_or_deque::MapOrDeque;

pub mod entry {
    #[derive(Clone)]
    pub struct HeightMap { pub inner: std::collections::BTreeMap<u64, u64> }
    pub struct AddrSet { pub inner: MapOrDeque<Addr, (NonZeroU64, NonZeroU64)> }
    impl Clone for AddrSet {
        fn clone(&self) -> Self {
            AddrSet { inner: self.inner.clone() }
        }
    }

    use super::{Addr, MapOrDeque};
    use std::num::NonZeroU64;

    #[derive(Clone)]
    pub struct Entry {
        pub a: Option<u64>,
        pub set: AddrSet,
        pub map: HeightMap,
    }
}
use entry::Entry;

pub type Set = MapOrDeque<Addr, (NonZeroU64, NonZeroU64)>;

pub struct Tracker<V> {
    pub history: MapOrDeque<u64, V>,
    pub height: u64,
    pub other: u64,
    pub current: V,
    pub max: usize,
}

impl<V: Clone> Tracker<V> {
    #[inline(never)]
    pub fn record(&mut self, h: u64) {
        self.history.insert(h, self.current.clone());
        while self.history.len() > self.max {
            self.history.pop_first();
        }
    }
}

#[unsafe(no_mangle)]
pub fn probe_record(t: &mut Tracker<Entry>, h: u64) {
    t.height = h;
    t.record(h);
}

#[unsafe(no_mangle)]
pub fn probe_drop_entry(a: Entry, b: Entry) {
    drop(a);
    drop(b);
}

#[unsafe(no_mangle)]
pub fn probe_clone_set(a: &Set) -> Set {
    a.clone()
}

#[unsafe(no_mangle)]
pub fn probe_clone_set2(a: &Set) -> Set {
    a.clone()
}

fn main() {
    let new_set = || MapOrDeque::Deque(VecDeque::new());
    let e = || Entry { a: None, set: entry::AddrSet { inner: new_set() }, map: entry::HeightMap { inner: BTreeMap::new() } };
    let mut t2 = Tracker { history: MapOrDeque::Deque(VecDeque::new()), height: 0, other: 0, current: e(), max: 3 };
    let f2: fn(&mut Tracker<Entry>, u64) = std::hint::black_box(probe_record);
    f2(&mut t2, 9);
    let g2: fn(Entry, Entry) = std::hint::black_box(probe_drop_entry);
    g2(e(), e());
    let c1: fn(&Set) -> Set = std::hint::black_box(probe_clone_set);
    let c2: fn(&Set) -> Set = std::hint::black_box(probe_clone_set2);
    let s0: Set = new_set();
    drop(c1(&s0));
    drop(c2(&s0));
    let _ = NonZeroU64::new(1);
}
