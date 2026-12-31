//! RE-008 #3926. Offline request comparison. Only synthetic tests are run. MIT.
use chrono::NaiveDateTime;
use entry::{Entry, VacantEntry};
use host::{Counter, Counters, Writer};
use parking_lot::Mutex;
use std::{collections::BTreeSet, hint::black_box, sync::Arc};

pub type Hash = [u8; 32];

#[repr(C)]
pub struct Query {
    pub until: Hash,
    pub after: u64,
}

/// Field names are inferred; order and types are the ones that reproduce the stores of the node.
pub struct Pending {
    pub started: NaiveDateTime,
    pub after: u64,
    pub done: bool,
    pub last: Option<NaiveDateTime>,
    pub replies: BTreeSet<u8>,
}

type Slot<'a> = Entry<'a, Hash, Pending>;

pub mod body {
    use super::*;
    pub fn start(
        lines: &Arc<Mutex<Writer>>,
        counters: &Arc<Mutex<Counters>>,
        query: &Query,
        now: &NaiveDateTime,
    ) -> Pending {
        lines.lock().put(&("Registering request", query));
        counters.lock().record(Counter::Registered, 1);
        Pending {
            started: *now,
            after: query.after,
            done: false,
            last: None,
            replies: BTreeSet::new(),
        }
    }
}

#[inline(always)]
pub fn register<'a>(
    slot: Slot<'a>,
    lines: &Arc<Mutex<Writer>>,
    counters: &Arc<Mutex<Counters>>,
    query: &Query,
    now: &NaiveDateTime,
) -> &'a mut Pending {
    slot.or_insert_with(|| body::start(lines, counters, query, now))
}

// Second users of the insertion functions keep them out of line, as in the node. A build device, not a claim.
#[inline(never)]
pub fn plain<'a>(slot: Slot<'a>, value: Pending) -> &'a mut Pending {
    slot.or_insert(value)
}

#[inline(never)]
pub fn vacant<'a>(slot: VacantEntry<'a, Hash, Pending>, value: Pending) -> &'a mut Pending {
    slot.insert(value)
}

fn main() {
    black_box((
        promote as *const (),
        shrink as *const (),
        other as *const (),
        reason as *const (),
        find as *const (),
    ));
    black_box(request as *const ());
    black_box(host::cadence::duration_from_seconds as *const ());
    black_box((
        register as *const (),
        plain as *const (),
        vacant as *const (),
    ));
}

use host::cadence;
#[repr(C)]
pub struct Store {
    prefix: [u64; 69],
    entries: entry::L1Map<Hash, Pending>,
    middle: [u64; 13],
    writer: Arc<Mutex<Writer>>,
    reserved: u64,
    counters: Arc<Mutex<Counters>>,
    word: u64,
}

fn deadline(previous: NaiveDateTime) -> NaiveDateTime {
    let t = cadence::duration_from_seconds(1.0);
    let delta = chrono::TimeDelta::nanoseconds(t.as_nanos().min(i64::MAX as u128) as i64);
    previous
        .checked_add_signed(delta)
        .unwrap_or(NaiveDateTime::MAX)
}

#[inline(never)]
#[no_mangle]
pub fn request(store: &mut Store, now: &NaiveDateTime, key: &Hash, reason: u8) -> Option<Query> {
    let query = Query {
        until: *key,
        after: store.word,
    };
    let slot = store.entries.entry(*key);
    let row = register(slot, &store.writer, &store.counters, &query, now);
    row.replies.insert(reason);
    if row.last.is_some_and(|t| *now < deadline(t)) || row.done {
        return None;
    }
    row.after = query.after;
    row.started = *now;
    row.done = true;
    report(&mut store.writer.lock(), &query, &row.replies);
    store.counters.lock().record(Counter::F, 1);
    Some(query)
}

use host::{rotate, wall, Stream, ENABLED};
#[repr(C)]
pub struct Report<'a>(NaiveDateTime, &'static str, &'a Query, &'a BTreeSet<u8>);
#[inline(never)]
fn write(out: &mut Stream, time: &NaiveDateTime, event: &Report) {
    black_box((time, event));
    out.slots[0] += 1;
    out.slots[2] = event.2.after;
    out.slots[3] = event.3.len() as u64;
    out.slots[4] = event.2.until[0] as u64;
}
#[inline(always)]
fn report(l: &mut Writer, q: &Query, reasons: &BTreeSet<u8>) {
    let t = wall();
    let event = Report(t, "Making request", q, reasons);
    let next = rotate(l, &{ t });
    if let Some(w) = l.stream.as_mut() {
        if let Some((day, hour, label)) = next {
            *w = host::open(label);
            l.day = Some(day);
            l.hour = hour;
        }
        write(w, &t, &event);
        l.last = t;
        if l.extra != 0 && ENABLED.load(std::sync::atomic::Ordering::Relaxed) {
            if let Some(w) = l.stream.as_mut() {
                drop(host::flush(w));
            }
        }
    }
}

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, VecDeque};
type Ring = VecDeque<(Hash, Pending)>;
type Tree = BTreeMap<Hash, Pending>;
#[inline(never)]
fn promote(r: Ring) -> Tree {
    r.into_iter().collect()
}
#[inline(never)]
fn shrink(t: Tree) -> Ring {
    t.into_iter().collect()
}
#[inline(never)]
fn other(r: &Ring, k: &Hash) -> Option<&'static ()> {
    r.binary_search_by(|(v, _)| v.cmp(k)).ok().map(|_| &())
}
#[inline(never)]
fn reason(r: &mut BTreeSet<u8>, n: u8) -> bool {
    r.insert(n)
}
#[inline(never)]
fn find(r: &mut Tree, k: Hash) -> bool {
    r.entry(k).or_insert_with(|| panic!()).done
}
