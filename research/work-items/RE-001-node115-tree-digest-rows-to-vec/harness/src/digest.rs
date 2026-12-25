use std::collections::{BTreeMap, VecDeque, btree_map};
use std::hint::black_box as b;

pub type Key = [u8; 32];
/// 88 bytes: two plain words, then the shared owner.
#[repr(C)]
pub struct Val(pub [u64; 2], pub Owner);
/// 72 bytes; the first word is a vector capacity, so that 1 << 63 is free.
#[repr(C)]
pub struct Owner(std::mem::ManuallyDrop<Vec<u64>>, [u64; 6]);
impl Owner {
    pub fn peek(&self) -> u64 {
        self.1[3]
    }
}
impl Drop for Owner {
    #[inline(never)]
    fn drop(&mut self) {
        if b(false) {
            panic!("unwind");
        }
        b(&mut self.1);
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
#[cfg(a6)]
#[inline(never)]
pub fn rows(v: Vec<(Key, Val)>) {
    drop(v)
}
#[inline(never)]
pub fn keep() {
    b(Map::remove as *const ());
    #[cfg(a6)]
    b(rows as *const ());
    #[cfg(a9)]
    b(std::ptr::drop_in_place::<Vec<(Key, Val)>> as *const ());
}
