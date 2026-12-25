use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as b;

pub type Key = String;
pub struct Row {
    a: [u64; 4],
    name: String,
    b: [u64; 11],
}
/// 112 bytes: a vector of 144-byte rows that own a string, and eleven words.
#[repr(C)]
pub struct Val(Vec<Row>, [u64; 11]);
impl Val {
    pub fn peek(&self) -> u64 {
        self.1[3] ^ self.0[0].a[1] ^ self.0[0].b[1]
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
