//! RE-009 #3910. Archive row tracker for an eight-byte suffix. Compile only.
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
            // A rejected part and a failed decode both leave the height unset.
            // Keep this test separate from the check of the resulting Option.
            #[cfg(not(ctl_guard))]
            let part = std::iter::once(L::suffix(rest))
                .take_while(|item| match item {
                    Ok(key) => key.is_some(),
                    Err(_) => false,
                })
                .fold(None, |found, item| item.unwrap_or(found));
            #[cfg(ctl_guard)]
            let part = Self::key(rest);
            if let Some(l) = part {
                last = Some(l);
                if first.is_none() {
                    if self.mode.tracking() == Tracking::First {
                        return Rows::First(l);
                    }
                    first = Some(l);
                }
            }
            #[cfg(not(ctl_wrap))]
            {
                rows = rows.saturating_add(1);
            }
            #[cfg(ctl_wrap)]
            {
                rows = rows.wrapping_add(1);
            }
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

#[inline(always)]
fn get_rows<'a>(e: Entry<'a, (), Rows<u64>>, t: &Table<(), u64>, k: &()) -> &'a mut Rows<u64> {
    e.or_insert_with(|| t.scan(k, 0))
}
// Separate roots force a distinct Entry instance and iterator destructor.
#[no_mangle]
pub fn scan_row<'a>(e: Entry<'a, (), Rows<u64>>, t: &Table<(), u64>, k: &()) -> &'a mut Rows<u64> {
    get_rows(e, t, k)
}

#[no_mangle]
pub fn scan_again<'a>(e: Entry<'a, (), Rows<u64>>, t: &Table<(), u64>, k: &()) -> &'a mut Rows<u64> {
    get_rows(e, t, k)
}
#[no_mangle]
pub fn keep_concat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}
#[no_mangle]
pub fn first(t: &Table<(), u64>) -> bool {
    let mut i = t.db.raw_iterator();
    i.seek_to_first();
    i.valid()
}
