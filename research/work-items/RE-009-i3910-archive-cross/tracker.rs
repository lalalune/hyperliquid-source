//! Tracker family, comparing the archive and both hash index specializations.
use std::collections::BTreeMap;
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
            if let Some(l) = Self::key(rest) {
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

pub enum Cache<K, L> {
    Off,
    On(BTreeMap<K, Rows<L>>),
    Other(u64),
}
impl<K: Part + Ord, L: Part> Cache<K, L> {
    pub fn track<'a>(&'a mut self, t: &Table<K, L>, k: K) -> Option<&'a mut Rows<L>> {
        if let Cache::On(m) = self {
            Some(entry(m.entry(k), t, &k))
        } else {
            None
        }
    }
}

#[inline(always)]
pub fn entry<'a, K: Part + Ord, L: Part>(
    e: Entry<'a, K, Rows<L>>,
    t: &Table<K, L>,
    k: &K,
) -> &'a mut Rows<L> {
    e.or_insert_with(|| t.scan(k, L::default()))
}
