// Clean-room probe for node #115 0x420b900 (abci, issue #3923). MIT.
// Local names; layouts are grounded in the observed offsets (see README).
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type Addr = [u8; 20];

pub enum History<V> {
    Small(VecDeque<(u64, V)>),
    Large(BTreeMap<u64, V>),
}

impl<V> History<V> {
    pub fn len(&self) -> usize {
        match self {
            History::Small(d) => d.len(),
            History::Large(m) => m.len(),
        }
    }

    #[inline(never)]
    pub fn insert(&mut self, k: u64, v: V) -> Option<V> {
        match self {
            History::Small(d) => {
                if let Some(e) = d.iter_mut().find(|e| e.0 == k) {
                    return Some(std::mem::replace(&mut e.1, v));
                }
                if d.len() >= 32 {
                    let m: BTreeMap<u64, V> = std::mem::take(d).into_iter().collect();
                    *self = History::Large(m);
                    return self.insert(k, v);
                }
                d.push_back((k, v));
                None
            }
            History::Large(m) => m.insert(k, v),
        }
    }

    #[inline(never)]
    pub fn pop_first(&mut self) -> Option<(u64, V)> {
        match self {
            History::Small(d) => d.pop_front(),
            History::Large(m) => m.pop_first(),
        }
    }
}

pub struct Tracker {
    pub history: History<BTreeSet<Addr>>,
    pub height: u64,
    pub other: u64,
    pub current: BTreeSet<Addr>,
    pub max: usize,
}

impl Tracker {
    #[inline(never)]
    pub fn record(&mut self, h: u64) {
        self.history.insert(h, self.current.clone());
        while self.history.len() > self.max {
            self.history.pop_first();
        }
    }
}

#[unsafe(no_mangle)]
pub fn probe_entry(t: &mut Tracker, h: u64) {
    t.height = h;
    t.record(h);
}

#[unsafe(no_mangle)]
pub fn probe_drop(a: BTreeSet<Addr>, b: BTreeSet<Addr>) {
    drop(a);
    drop(b);
}

fn main() {
    let mut t = Tracker {
        history: History::Small(Default::default()),
        height: 0,
        other: 0,
        current: BTreeSet::new(),
        max: std::hint::black_box(4),
    };
    let f: fn(&mut Tracker, u64) = std::hint::black_box(probe_entry);
    f(&mut t, std::hint::black_box(7));
    let g: fn(BTreeSet<Addr>, BTreeSet<Addr>) = std::hint::black_box(probe_drop);
    g(BTreeSet::new(), BTreeSet::new());
}
