#![forbid(unsafe_code)]
use crate::{State, User};
use indexmap::IndexMap;
use std::hash::{BuildHasher, Hasher};

pub struct DummyHasher(u64);
impl Hasher for DummyHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(31).wrapping_add(b as u64);
        }
    }
}

pub struct DummyBuild;
impl BuildHasher for DummyBuild {
    type Hasher = DummyHasher;
    fn build_hasher(&self) -> DummyHasher {
        DummyHasher(0)
    }
}

#[inline(never)]
pub fn keep_a(m: &IndexMap<User, User, DummyBuild>, k: &User) -> Option<usize> {
    m.get_index_of(k)
}

#[inline(never)]
pub fn keep_b(m: &IndexMap<User, User, DummyBuild>, k: &User) -> Option<User> {
    m.get(k).copied()
}

pub fn lookup_master(state: &State, user: User) -> Option<User> {
    state.sub_to_master.get(&user).copied()
}
