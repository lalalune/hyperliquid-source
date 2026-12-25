//! Writers and observers that the vote record owns.
use super::*;
use std::collections::{BTreeMap, VecDeque};

/// Writer of lines into files by day, 0xb0 bytes.
pub struct Liner { parts: [Owned; 4], rest: [u64; 18] }
impl Liner {
    #[inline(never)]
    pub fn new(name: &str) -> Liner {
        work(&name);
        black_box(name);
        some()
    }
    #[inline(never)]
    pub fn hourly(self) -> Liner {
        work(&self);
        black_box(self);
        some()
    }
}

/// Observer of a latency, 0x260 bytes.
#[repr(C)]
pub struct Observer { pub share: Option<f64>, a: P5, b: [u64; 74 - PART] }
impl Observer {
    #[inline(never)]
    pub fn new(kind: u8, name: &str, limit: f64) -> Observer {
        work(&limit);
        black_box((kind, name, limit));
        some()
    }
}

pub enum Store<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
impl<K, V> Store<K, V> {
    #[inline(always)]
    pub fn new() -> Self {
        Store::Small(VecDeque::new())
    }
}
