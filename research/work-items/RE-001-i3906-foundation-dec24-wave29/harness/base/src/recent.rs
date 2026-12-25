//! 0x23fea20: drops expired entries. Field and type names are inferred. MIT.
use std::collections::VecDeque;
use crate::{l1_map::L1Map, time::*};
/// Larger `hi` first, then smaller `lo`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key { pub hi: std::cmp::Reverse<u32>, pub lo: u64 }
pub enum Two { A(u64), B(u64) }
/// Slab entry; `next` links the entries in order of age.
#[repr(C)]
pub struct Node { pub kind: Two, pub next: Option<usize>, pub a: [u64; 19], pub at: u64, pub b: [u64; 10] }
#[repr(C)]
pub struct Recent { pub v: [u64; 4], pub head: Option<usize>, pub queue: VecDeque<(Key, Time)>, pub keys: L1Map<Key, u64> }
const _: () = { use std::mem::offset_of as o; assert!(o!(Node, at) == 0xb8 && size_of::<Option<Node>>() == 0x110 && size_of::<(Key, Time)>() == 32 && o!(Recent, keys) == 0x50) };
use crate::age::expired;
impl Recent {
    #[inline(never)]
    pub fn prune(&mut self, now: &Time, ttl: f64, rows: &[Option<Node>]) {
        let mut any = false;
        while let Some(i) = self.head {
            let Some(row) = rows.get(i).and_then(|r| r.as_ref()) else { self.head = None; break };
            if !expired(now, row.at, ttl) { break }
            self.head = row.next;
            any = true;
        }
        if any { self.keys.clear(); self.queue.clear(); }
        while let Some(e) = self.queue.front() {
            let time = e.1;
            let key = e.0;
            if !expired(now, ms(&time), ttl) { break }
            self.queue.pop_front();
            if self.keys.remove(&key).is_some() {
                while let Some(e) = self.keys.first_entry() {
                    if *e.key() > key { break }
                    e.remove_entry();
                }
            }
        }
    }
}
