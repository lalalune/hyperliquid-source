use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
pub use chrono::{NaiveDateTime, Utc};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get_mut(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get_mut(key),
        }
    }
}

pub struct Liner {
    pub buf: Vec<u8>,
    pub last: NaiveDateTime,
}

pub trait Line {
    fn put(&self, out: &mut Vec<u8>);
}

impl<A: AsRef<str>, B: std::fmt::Display> Line for (A, B) {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.0.as_ref().as_bytes());
        out.extend_from_slice(self.1.to_string().as_bytes());
    }
}

