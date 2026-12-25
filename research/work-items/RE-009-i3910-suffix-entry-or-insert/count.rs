//! Row-count probe: the closure behind the vacant tracker entry of a table key (static library only).
//! ../RE-009-i3910-table-entry-count/count.rs plus the block table at the end.
extern crate rocksdb;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::{collections::btree_map::Entry, time::Instant};
use table::*;

/// Tracker state of one table key.
pub enum Rows<L> {
    Empty,
    First(L),
    Span { first: L, last: L, rows: u64 },
}

#[cfg(not(ctl_threshold))]
const SLOW: u64 = 5000;
#[cfg(ctl_threshold)]
const SLOW: u64 = 5001;

trait Scan<K: Part, L: Part> {
    fn scan(&self, k: &K, l: L) -> Rows<L>;
}

impl<K: Part, L: Part> Scan<K, L> for Table<K, L> {
    #[inline(always)]
    fn scan(&self, k: &K, l: L) -> Rows<L> {
        let start = Instant::now();
        let mut iter = self.db.raw_iterator();
        let seek = self.row_key(*k, l);
        iter.seek(seek);
        let prefix = self.row_prefix(*k);
        let mut first = None;
        let mut last = None;
        let mut rows = 0u64;
        while iter.valid() {
            let Some(key) = iter.key() else { break };
            let Some(rest) = key.strip_prefix(prefix.as_slice()) else {
                break;
            };
            if let Some(l) = L::key(rest) {
                #[cfg(not(ctl_order))]
                {
                    last = Some(l);
                }
                if first.is_none() {
                    if self.mode.tracking() == Tracking::First {
                        return Rows::First(l);
                    }
                    first = Some(l);
                }
                #[cfg(ctl_order)]
                {
                    last = Some(l);
                }
            }
            rows = rows.saturating_add(1);
            iter.next();
        }
        if rows > SLOW {
            startup_word();
            let _ = start.elapsed();
        }
        match (first, last) {
            (Some(first), Some(last)) => match self.mode.tracking() {
                Tracking::Rows => Rows::Span { first, last, rows },
                Tracking::Nothing => Rows::Empty,
                Tracking::First => Rows::First(first),
            },
            _ => Rows::Empty,
        }
    }
}

// Each table has two callers so that the Entry instance stays a function of its own, and one more
// iterator user so that the iterator drop does. These are harness devices, not claims about #115.
macro_rules! table {
    ($a:ident $b:ident $it:ident $k:ty) => {
        #[no_mangle]
        pub fn $a<'a>(e: Entry<'a, $k, Rows<()>>, t: &Table<$k, ()>, k: &$k) -> &'a mut Rows<()> {
            fill(e, t, k)
        }
        #[no_mangle]
        pub fn $b<'a>(e: Entry<'a, $k, Rows<()>>, t: &Table<$k, ()>, k: &$k) -> &'a mut Rows<()> {
            fill(e, t, k)
        }
        #[no_mangle]
        pub fn $it(t: &Table<$k, ()>) -> bool {
            let mut i = t.db.raw_iterator();
            i.seek_to_first();
            i.valid()
        }
    };
}

#[inline(always)]
fn fill<'a, K: Part + Ord>(e: Entry<'a, K, Rows<()>>, t: &Table<K, ()>, k: &K) -> &'a mut Rows<()> {
    e.or_insert_with(|| t.scan(k, ()))
}

table!(hash_a hash_b hash_i [u8; 32]);
table!(address_a address_b address_i [u8; 20]);
table!(slot_a slot_b slot_i Slot);

/// Smallest suffix, where the scan of the block table starts.
#[cfg(not(ctl_seek))]
const LOW: u64 = 0;
#[cfg(ctl_seek)]
const LOW: u64 = 1;

// The block table: no key part before the suffix, so the tracker map holds one value.
macro_rules! suffix_table {
    ($a:ident $b:ident $it:ident) => {
        #[no_mangle]
        pub fn $a<'a>(e: Entry<'a, (), Rows<u64>>, t: &Table<(), u64>, k: &()) -> &'a mut Rows<u64> {
            e.or_insert_with(|| t.scan(k, LOW))
        }
        #[no_mangle]
        pub fn $b<'a>(e: Entry<'a, (), Rows<u64>>, t: &Table<(), u64>, k: &()) -> &'a mut Rows<u64> {
            e.or_insert_with(|| t.scan(k, LOW))
        }
        #[no_mangle]
        pub fn $it(t: &Table<(), u64>) -> bool {
            let mut i = t.db.raw_iterator();
            i.seek_to_first();
            i.valid()
        }
    };
}
suffix_table!(block_a block_b block_i);

/// A concat user with a run-time length, so the length argument is not folded away.
#[no_mangle]
pub fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}
