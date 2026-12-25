//! Row tracker probe: `BTreeMap::Entry::or_insert_with` with the table scan inlined into it.
//! Independently authored from the #115 bodies listed in README.md. All names are inferred.
use std::{collections::btree_map::Entry, time::Instant};
use table::*;

/// What the tracker keeps for one table key.
pub enum Rows<L> {
    Empty,
    First(L),
    Span { first: L, last: L, rows: u64 },
}

/// Row count above which #115 looks at the startup value.
const SLOW: u64 = 5000;

#[inline(always)]
fn scan<K: Part, L: Part>(table: &Table<K, L>, k: &K, l: L) -> Rows<L> {
    let start = Instant::now();
    let mut iter = table.db.raw_iterator();
    let seek = table.row_key(*k, l);
    iter.seek(seek);
    let prefix = table.row_prefix(*k);
    let mut first = None;
    let mut last = None;
    let mut rows = 0u64;
    while iter.valid() {
        let Some(key) = iter.key() else { break };
        let Some(rest) = key.strip_prefix(prefix.as_slice()) else { break };
        #[cfg(not(neg_or_none))]
        let found = Table::<K, L>::key(rest);
        #[cfg(neg_or_none)]
        let found = Table::<K, L>::key(rest).or(None);
        if let Some(l) = found {
            last = Some(l);
            if first.is_none() {
                if table.mode.tracking() == Tracking::First {
                    return Rows::First(l);
                }
                first = Some(l);
            }
        }
        rows = rows.saturating_add(1);
        iter.next();
    }
    #[cfg(not(neg_limit))]
    let slow = rows > SLOW;
    #[cfg(neg_limit)]
    let slow = rows >= SLOW;
    if slow {
        startup_word();
        let _ = start.elapsed();
    }
    match (first, last) {
        (Some(first), Some(last)) => match table.mode.tracking() {
            Tracking::Rows => Rows::Span { first, last, rows },
            Tracking::Nothing => Rows::Empty,
            Tracking::First => Rows::First(first),
        },
        _ => Rows::Empty,
    }
}

/// Both callers of a table use this one closure type, so `or_insert_with` stays a function of its own.
fn start<'a, K: Part, L: Part + 'a>(t: &'a Table<K, L>, k: &'a K) -> impl FnOnce() -> Rows<L> + 'a {
    move || scan(t, k, L::default())
}

macro_rules! probes {
    ($a:ident $b:ident $c:ident $k:ty, $l:ty) => {
        #[no_mangle]
        pub fn $a<'a>(e: Entry<'a, $k, Rows<$l>>, t: &Table<$k, $l>, k: &$k) -> &'a mut Rows<$l> {
            e.or_insert_with(start(t, k))
        }
        #[no_mangle]
        pub fn $b<'a>(e: Entry<'a, $k, Rows<$l>>, t: &Table<$k, $l>, k: &$k) -> &'a mut Rows<$l> {
            e.or_insert_with(start(t, k))
        }
        /// Second users keep the key builders and the iterator out of line, as in #115.
        #[no_mangle]
        pub fn $c(t: &Table<$k, $l>, k: $k, l: $l) -> (Vec<u8>, Vec<u8>, bool) {
            let i = t.db.raw_iterator();
            (t.row_key(k, l), t.row_prefix(k), i.valid())
        }
    };
}
probes!(count_unit count_unit_2 unit_users (), u64);
probes!(count_hub count_hub_2 hub_users [u8; 32], ());
// Sorts after the function above, so that the unwind entry of that one is not the last of its object.
probes!(count_after count_after_2 after_users u64, ());

#[no_mangle]
pub fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}
