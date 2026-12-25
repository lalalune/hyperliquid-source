use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as b;

use std::mem::ManuallyDrop;
pub type Key = u64;
pub enum Hybrid<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
/// 160 bytes with two hybrid maps in front; its cleanup is a call.
#[repr(C)]
pub struct Val(ManuallyDrop<Hybrid<u64, u64>>, ManuallyDrop<Hybrid<u64, [u64; 4]>>, [u64; 12]);
impl Val {
    pub fn peek(&self) -> u64 {
        self.2[3]
    }
}
impl Drop for Val {
    #[inline(never)]
    fn drop(&mut self) {
        if b(false) {
            panic!("unwind");
        }
        b(&mut self.2);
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
