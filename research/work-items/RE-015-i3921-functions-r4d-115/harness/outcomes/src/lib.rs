//! Open outcomes of the chain.
#![forbid(unsafe_code)]
use indexmap::IndexMap;
use std::hint::black_box;

pub mod error;
pub use error::Error;

#[repr(C)]
pub struct Outcomes {
    pub pad: [u64; 27],
    /// +0xd8
    pub rows: IndexMap<u64, Outcome>,
    pub pad1: [u64; 9],
    /// +0x168
    pub next: u64,
}
#[derive(Default)]
pub struct Outcome {
    pub name: String,
    pub description: String,
    pub rest: [u64; 7],
}

/// 0x50-byte record of a closed outcome.
#[derive(Default)]
pub struct Closed {
    pub name: String,
    pub text: String,
    pub rest: [u64; 4],
}
pub struct Closeds {
    pub rows: IndexMap<u64, Closed>,
}
impl Closeds {
    pub fn get(&self, id: u64) -> Option<&Closed> {
        self.rows.get(&id)
    }
}

impl Outcomes {
    /// The refusal of a missing id is made and released here, so its release is this crate's copy (0x46ec470).
    pub fn is_open(&self, id: u64) -> bool {
        if self.rows.contains_key(&id) {
            return true;
        }
        drop(Error::UnknownOutcome);
        false
    }
    /// An id that was given out and has no open outcome any more.
    pub fn settled(&self, id: u64) -> Result<u64, Error> {
        if id >= self.next {
            return Err(Error::UnknownOutcome);
        }
        if self.is_open(id) {
            return Err(Error::OpenOutcome);
        }
        Ok(id)
    }
}

/// Other users of maps by u64. In the node the hash 0x47172c0 and its SipHash write are shared and called, not inlined.
#[inline(never)]
pub fn other_users<V: Default>(m: &mut IndexMap<u64, V>, k: &u64) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, V::default()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
}
/// Another user of the release of a refusal, which otherwise would be folded into `is_open`.
#[inline(never)]
pub fn release(first: Error, second: Error) {
    black_box((&first, &second));
}
#[inline(never)]
pub fn keep() {
    black_box(release as *const ());
    black_box(other_users::<Outcome> as *const ());
    black_box(other_users::<Closed> as *const ());
    black_box(other_users::<u64> as *const ());
    black_box(other_users::<[u64; 2]> as *const ());
    black_box(other_users::<String> as *const ());
}
