use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as b;

pub type Key = u32;
/// 24 bytes: a vector of 16-byte plain elements.
pub struct Val(Vec<[u64; 2]>);
impl Val {
    pub fn peek(&self) -> u64 {
        self.0.len() as u64
    }
}
pub enum Map {
    Small(VecDeque<(Key, Val)>),
    Large(BTreeMap<Key, Val>),
}
impl Map {
    #[inline(never)]
    pub fn remove(&mut self, k: &Key) -> Option<Val> {
        match self {
            Map::Small(r) => {
                let i = r.iter().position(|x| x.0 == *k)?;
                r.remove(i).map(|x| x.1)
            }
            Map::Large(t) => {
                let v = t.remove(k);
                if t.len() < 32 {
                    *self = Map::Small(std::mem::take(t).into_iter().collect());
                }
                v
            }
        }
    }
}
#[inline(never)]
pub fn keep() {
    b(Map::remove as *const ());
}
