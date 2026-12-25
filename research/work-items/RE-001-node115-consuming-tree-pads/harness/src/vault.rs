use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as b;

pub type Key = [u8; 20];
/// Three states in one word, so that 3 is free.
#[repr(u64)]
pub enum State {
    A,
    B,
    C,
}
/// 184 bytes; its cleanup is a call.
#[repr(C)]
pub struct Val(State, [u64; 22]);
impl Val {
    pub fn peek(&self) -> u64 {
        self.1[3]
    }
}
impl Drop for Val {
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
#[inline(never)]
pub fn keep() {
    b(Map::remove as *const ());
}
