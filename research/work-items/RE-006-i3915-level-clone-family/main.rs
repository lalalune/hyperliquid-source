//! RE-006 #3915. A candidate layout for the value cloned at 0x51f8a10.
//! Reuse the MIT harness's allocator and tree/ring newtype.
#[path = "../RE-006-node115-orderbook-holder-clone-51f8a10/harness/main.rs"]
mod prior;
use prior::Map;
use std::collections::{VecDeque, btree_map::IntoIter};
use std::hint::black_box;
use std::mem::{offset_of, size_of};

#[derive(Clone)]
pub struct Key {
    oid: u64,
    rate: u32,
}

#[derive(Clone)]
pub struct Timed {
    key: Key,
    time: [u32; 3],
}

pub struct Level {
    first: Option<u64>,
    last: Option<u64>,
    priorities: Map<Key, u64>,
    queue: VecDeque<Timed>,
    cursor: Option<u64>,
    summary: prior::Pair,
}

const _: () = {
    assert!(offset_of!(Key, oid) == 0 && offset_of!(Timed, key) == 0);
    assert!(size_of::<Key>() == 16 && offset_of!(Key, rate) == 8);
    assert!(size_of::<Timed>() == 32 && offset_of!(Timed, time) == 16);
    assert!(size_of::<Level>() == 0x80);
    assert!(offset_of!(Level, first) == 0 && offset_of!(Level, last) == 16);
    assert!(offset_of!(Level, cursor) == 32 && offset_of!(Level, queue) == 48);
    assert!(offset_of!(Level, priorities) == 80 && offset_of!(Level, summary) == 112);
};

impl Clone for Level {
    fn clone(&self) -> Self {
        Self {
            first: self.first.clone(),
            last: self.last.clone(),
            summary: self.summary.clone(),
            priorities: self.priorities.clone(),
            queue: self.queue.clone(),
            cursor: self.cursor.clone(),
        }
    }
}

#[inline(never)]
pub fn copy_level(source: &Level) -> Level {
    source.clone()
}

pub fn take_next(iter: &mut IntoIter<Key, u64>) -> Option<(Key, u64)> {
    iter.next()
}

fn main() {
    black_box(take_next as *const ());
    black_box(copy_level as fn(&Level) -> Level);
}
