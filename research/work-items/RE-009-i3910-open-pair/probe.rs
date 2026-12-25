//! Linux #115 archive stores. Static library or synthetic fixture tests only.
//! Field names and the optional tuple type are projections of observed accesses.
//! No table, database, or writer object is transmuted from target memory.
#![allow(dead_code)]
#[cfg(test)]
mod harness;
#[cfg(test)]
use harness::{emit, rocksdb};
include!("allocator.rs");
mod rule;
use chrono::{DateTime, Utc};
use rmp::encode::ValueWriteError;
use rule::{Mode, Progress};
use serde::Serialize;
use std::{
    collections::{btree_map::Entry, BTreeMap},
    sync::Arc,
    time::Instant,
};
use Mode::*;
type Key = [u8; 32];
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Lookup {
    pub block_number: u64,
    pub index: u64,
}
#[repr(C)]
pub struct Route {
    prefix: Vec<u8>,
    db: Arc<rocksdb::DB>,
    kind: Mode,
}
#[repr(C)]
pub struct Writer {
    state: i64,
    rest: [u64; 21],
}
#[repr(C)]
pub struct Table {
    // Only the enabled (== 1) map is read. This owned probe always constructs
    // a map. Its initialization when disabled is not inferred.
    tracking: u32,
    pending: BTreeMap<Key, Progress>,
    record: Route,
    writer: Writer,
}
#[inline(always)]
fn lookup<'a, T>(entry: Entry<'a, Key, Progress>, r: &Route, k: &Key) -> &'a mut Progress {
    entry.or_insert_with(|| {
        let start = Instant::now();
        let mut iter = r.db.raw_iterator();
        iter.seek([prefix(r, *k), Vec::new()].concat());
        let bytes = prefix(r, *k);
        let mut scan = rule::Scan::new(r.kind);
        while iter.valid() {
            let Some(rest) = iter.key().and_then(|x| x.strip_prefix(&bytes[..])) else {
                break;
            };
            if let Some(done) = scan.observe(rest) {
                return done;
            }
            iter.next()
        }
        // The initializer of the slow-sample configuration cell remains unknown.
        if scan.slow_sample() {
            let _ = start.elapsed();
        }
        scan.finish()
    })
}
#[cfg(not(test))]
#[inline(never)]
// Observe the verified ABI boundary at 0x4e3c1e0 / 0x4e3ab60.
// Keep the two call sites distinct, as in RE-004-event-route-115.
fn emit<T>(w: &mut Writer, t: &DateTime<Utc>, row: &(Key, (), &T)) {
    std::hint::black_box(std::mem::size_of::<T>());
    std::hint::black_box((|_: &mut Writer, _: &DateTime<Utc>, _: &(Key, (), &T)| {}) as fn(_, _, _))(
        w, t, row,
    )
}
#[inline(always)]
fn prefix(t: &Route, k: Key) -> Vec<u8> {
    [t.prefix.clone(), k.to_vec()].concat()
}
#[inline(never)]
fn discard(e: std::io::Error) {
    drop(e)
}
#[inline(always)]
fn dispose(e: rmp_serde::encode::Error) {
    match e {
        rmp_serde::encode::Error::Syntax(s) => drop(s),
        rmp_serde::encode::Error::InvalidValueWrite(
            ValueWriteError::InvalidMarkerWrite(e) | ValueWriteError::InvalidDataWrite(e),
        ) => discard(e),
        _ => {}
    }
}
#[inline(always)]
fn serialize<T: Serialize>(v: &T, named: bool) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    #[cfg(test)]
    if let Some(err) = harness::fault(v, named) {
        return Err(err);
    }
    if named {
        rmp_serde::to_vec_named(v)
    } else {
        rmp_serde::to_vec(v)
    }
}
#[inline(always)]
fn encode<T: Serialize>(kind: Mode, v: &T) -> Vec<u8> {
    let named = match kind {
        EvmBlocks | EvmStateAccounts | EvmStateContracts | EvmStateStorage => true,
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
    };
    let r = serialize(v, named);
    match r {
        Ok(b) => b,
        Err(e) => {
            dispose(e);
            Vec::new()
        }
    }
}
#[inline(always)]
// RE-009-i3923-abci-lthash-stores/probe.rs supplies this equivalent
// overflowing-add then saturating-add spelling of the duplicate cmovae.
fn update(x: u64, y: u64) -> u64 {
    let (sum, overflow) = x.overflowing_add(y);
    if overflow {
        x.saturating_add(y)
    } else {
        sum
    }
}
#[inline(always)]
fn finish(kind: Mode, c: Option<&mut Progress>, n: u64) -> bool {
    use Progress::*;
    match kind {
        Candle
        | NonFundingLedgerUpdates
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
        | ValidatorBucketStats => match c {
            Some(state @ Empty) => *state = Counting(n),
            Some(Counting(x)) => *x = update(*x, n),
            _ => (),
        },
        EvmTxs | EvmBlockNumbers | EvmBlocks | SettledOutcomes | SettledQuestions
        | EvmStateAccounts | EvmStateContracts | EvmStateStorage => match c {
            Some(Empty) => return false,
            Some(Counting(x)) => *x = update(*x, n),
            _ => (),
        },
        FundingLedgerUpdates | BoleInterest | PortfolioSamples => match c {
            Some(state @ Empty) => *state = Fixed(n),
            Some(Counting(x)) => *x = update(*x, n),
            _ => (),
        },
    }
    true
}
#[inline(never)]
pub fn store<T: Serialize>(table: &mut Table, row: Option<(Key, (), &T)>) {
    let _start = Instant::now();
    let mut batch = rocksdb::WriteBatch::default();
    if let Some((key, (), v)) = row {
        // The pending lookup keeps its own key while the row feeds the journal.
        let tracked = key;
        let progress = (table.tracking == 1).then(|| {
            let route = &table.record;
            lookup::<T>(table.pending.entry(tracked), route, &tracked)
        });
        let values: Vec<_> = std::iter::once(v).collect();
        let count = u64::from(!matches!(progress, Some(Progress::Counting(_))));
        for v in values {
            let w = &mut table.writer;
            let full_key = [prefix(&table.record, key), Vec::new()].concat();
            if w.state >= 0 {
                #[cfg(not(test))]
                let now = Utc::now();
                #[cfg(test)]
                let now = DateTime::<Utc>::UNIX_EPOCH;
                emit(w, &now, &(key, (), v));
            }
            batch.put(full_key, encode(table.record.kind, v));
        }
        if !finish(table.record.kind, progress, count) {
            return;
        }
    }
    if let Err(e) = table.record.db.write(batch) {
        let _msg = e.into_string();
    }
}
#[no_mangle]
pub fn retain() {
    std::hint::black_box(store::<u64> as *const ());
    std::hint::black_box(store::<Lookup> as *const ());
}
