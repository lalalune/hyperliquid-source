//! Storage archive write at 0x5828a30, Linux node #115. MIT.
//! Static object only. The fixture build uses an in-memory batch recorder.
//! The scan body is adapted from RE-009-i3910-table-entry-count/count.rs.
//! The application-specific writer, serializer and row release are call boundaries.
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

const SLOW: u64 = 5000;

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
            if let Ok(Some(l)) = L::suffix(rest) {
                last = Some(l);
                if first.is_none() {
                    if self.mode.tracking() == Tracking::First {
                        return Rows::First(l);
                    }
                    first = Some(l);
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

use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::BTreeMap;
#[cfg(not(fixture))]
use std::hint::black_box;

// The caller only projects number. Strides come from the archive release
// and the forwarder. Owned fields stand for opaque child destructors.
#[repr(C)]
pub struct BlockAndReceipts {
    before: [u64; 68],
    number: u64,
    metadata: [u64; 27],
    state: std::sync::atomic::AtomicU64,
    hash_kind: u8,
    hash: std::cell::Cell<[u8; 32]>,
    gap: [u8; 7],
    transactions: Vec<Owned<336>>,
    body_tail: [u64; 6],
    receipts: Vec<Owned<40>>,
    system_txs: Vec<Owned<288>>,
    calls: std::collections::VecDeque<Owned<56>>,
    highest: Option<[u8; 20]>,
}
#[repr(C)]
struct Owned<const N: usize>([u8; N]);
impl<const N: usize> Drop for Owned<N> {
    #[inline(never)]
    fn drop(&mut self) {
        #[cfg(not(fixture))]
        black_box((|_: &mut Self| {}) as fn(&mut Self))(self);
        #[cfg(fixture)]
        fixture::record_drop(N);
    }
}
#[no_mangle]
pub fn retain_row() -> unsafe fn(*mut BlockAndReceipts) {
    std::ptr::drop_in_place::<BlockAndReceipts>
}
impl Serialize for BlockAndReceipts {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // Preserve the Rust serde call with unconstrained result and unwind.
        // No wire-format or execution claim for this static-only stub.
        #[cfg(not(fixture))]
        {
            black_box((|_: &Self, s: S| s.serialize_unit()) as fn(&Self, S) -> _)(self, s)
        }
        #[cfg(fixture)]
        {
            fixture::serialize_number(self.number, s)
        }
    }
}
#[repr(C)]
pub struct Sink {
    // Signed first-word check of an optional 176-byte writer.
    capacity: isize,
    state: [u64; 21],
}
impl Sink {
    #[inline(never)]
    fn send(&mut self, t: &DateTime<Utc>, p: &(u64, &BlockAndReceipts)) {
        #[cfg(fixture)]
        {
            fixture::record_send(t, p.0, p.1.number);
        }
        #[cfg(not(fixture))]
        black_box(
            (|_: &mut Self, _: &DateTime<Utc>, _: &(u64, &BlockAndReceipts)| {}) as fn(_, _, _),
        )(self, t, p)
    }
}
#[repr(C)]
pub struct Archive {
    rows: Option<BTreeMap<(), Rows<u64>>>,
    table: Table<(), u64>,
    sink: Sink,
}
const _: () = {
    assert!(std::mem::size_of::<BlockAndReceipts>() == 992);
    assert!(std::mem::size_of::<Archive>() == 248);
    assert!(std::mem::offset_of!(BlockAndReceipts, number) == 544);
    assert!(std::mem::offset_of!(BlockAndReceipts, transactions) == 816);
    assert!(std::mem::offset_of!(BlockAndReceipts, receipts) == 888);
    assert!(std::mem::offset_of!(BlockAndReceipts, system_txs) == 912);
    assert!(std::mem::offset_of!(BlockAndReceipts, calls) == 936);
    assert!(std::mem::size_of::<Rows<u64>>() == 32);
    assert!(std::mem::size_of::<Sink>() == 176);
    assert!(std::mem::offset_of!(Archive, table) == 32);
    assert!(std::mem::offset_of!(Archive, sink) == 72);
};
#[inline(always)]
fn get_rows<'a>(e: Entry<'a, (), Rows<u64>>, t: &Table<(), u64>, k: &()) -> &'a mut Rows<u64> {
    e.or_insert_with(|| t.scan(k, 0))
}
// Additional roots prevent private children from being folded into store.
#[no_mangle]
pub fn scan_row<'a>(e: Entry<'a, (), Rows<u64>>, t: &Table<(), u64>, k: &()) -> &'a mut Rows<u64> {
    get_rows(e, t, k)
}
#[no_mangle]
pub fn keep_write() -> fn(&rocksdb::DB, rocksdb::WriteBatch) -> Result<(), rocksdb::Error> {
    rocksdb::DB::write
}
#[no_mangle]
pub fn keep_concat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}
#[no_mangle]
pub fn keep_drop(e: std::io::Error) {
    drop(e)
}
#[inline]
fn named(kind: Mode) -> bool {
    use Mode::*;
    match kind {
        Candle
        | FundingLedgerUpdates
        | NonFundingLedgerUpdates
        | BoleInterest
        | PortfolioSamples
        | UserFills
        | AssetTrades
        | LegacyRewardHistory
        | ExplorerUserTxs
        | FundingHistory
        | AssetCtxHistory
        | OrderHistory
        | UserTwapSliceFills
        | TwapHistory
        | UserPositionSamples
        | UserAggregatedFills
        | SpotEvents
        | GovProposals
        | DelegatorEvents
        | DelegatorRewardHistory
        | ValidatorBucketStats
        | EvmTxs
        | EvmBlockNumbers
        | SettledOutcomes
        | SettledQuestions => false,
        #[cfg(not(ctl_format))]
        EvmBlocks | EvmStateAccounts | EvmStateContracts | EvmStateStorage => true,
        #[cfg(ctl_format)]
        EvmBlocks => false,
        #[cfg(ctl_format)]
        EvmStateAccounts | EvmStateContracts | EvmStateStorage => true,
    }
}
// After RE-009-i3910-storage-dec24-block-write (5a8dd2bcae).
// Return an error from each branch before the empty-value fallback.
#[inline]
fn try_encode<T: Serialize>(kind: Mode, row: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    #[cfg(not(ctl_result))]
    {
        Ok(if named(kind) {
            rmp_serde::to_vec_named(row)?
        } else {
            rmp_serde::to_vec(row)?
        })
    }
    #[cfg(ctl_result)]
    {
        if named(kind) {
            rmp_serde::to_vec_named(row)
        } else {
            rmp_serde::to_vec(row)
        }
    }
}
#[inline]
fn encode<T: Serialize>(kind: Mode, row: &T) -> Vec<u8> {
    try_encode(kind, row).unwrap_or_else(|_| Vec::new())
}

#[no_mangle]
pub fn store(a: &mut Archive, row: BlockAndReceipts) {
    #[cfg(not(ctl_height))]
    let number = row.number;
    #[cfg(ctl_height)]
    let number = row.before[67];
    let _start = Instant::now();
    let batch = rocksdb::WriteBatch::default();
    if let Some(batch) = put_entry(a, batch, number, &row) {
        if let Err(e) = a.table.db.write(batch) {
            drop(e);
        }
    }
}
#[inline(always)]
fn put_entry(
    a: &mut Archive,
    mut batch: rocksdb::WriteBatch,
    number: u64,
    row: &BlockAndReceipts,
) -> Option<rocksdb::WriteBatch> {
    // Single block specialization of the generic batch operation in
    // RE-009-i3910-storage-dec24-row-writes/harness/row/src/put.rs.
    for (k, n, value) in std::iter::once(((), number, row)) {
        let state = a.rows.as_mut().map(|m| get_rows(m.entry(k), &a.table, &k));
        let items: Vec<_> = std::iter::once((n, value)).collect();
        let previous = match state.as_deref() {
            Some(Rows::Span { last, .. }) => Some(*last),
            _ => None,
        };
        let (Some(&(first, _)), Some(&(end, _))) = (items.first(), items.last()) else {
            return None;
        };
        #[cfg(not(ctl_equal))]
        if previous.is_some_and(|p| first < p) {
            continue;
        }
        #[cfg(ctl_equal)]
        if previous.is_some_and(|p| first <= p) {
            continue;
        }
        let mut added = 0u64;
        for (l, value) in items {
            let key = a.table.row_key(k, l);
            let new = previous.is_none_or(|p| l > p);
            if a.sink.capacity >= 0 {
                #[cfg(not(fixture))]
                let now = Utc::now();
                #[cfg(fixture)]
                let now = DateTime::<Utc>::UNIX_EPOCH;
                a.sink.send(&now, &(l, value));
            }
            batch.put(key, encode(a.table.mode, value));
            added += new as u64;
        }
        let tracking = a.table.mode.tracking();
        if let Some(s) = state {
            match s {
                Rows::Empty => {
                    *s = match tracking {
                        Tracking::First => Rows::First(first),
                        Tracking::Rows => Rows::Span {
                            first,
                            last: end,
                            rows: added,
                        },
                        Tracking::Nothing => return None,
                    }
                }
                Rows::First(_) => {}
                Rows::Span { rows, last, .. } => {
                    *last = end;
                    let (sum, over) = rows.overflowing_add(added);
                    *rows = if over {
                        rows.saturating_add(added)
                    } else {
                        sum
                    };
                }
            }
        }
    }
    Some(batch)
}

#[cfg(fixture)]
mod fixture;
