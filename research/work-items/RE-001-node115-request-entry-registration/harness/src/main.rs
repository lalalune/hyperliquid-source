//! `L1Map` entry of an outstanding request, created on the first use of its key (node #115 0x24240b0).
//! Compiled for static comparison only; the program is never run. MIT.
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
    pub fn start(lines: &Arc<Mutex<Writer>>, counters: &Arc<Mutex<Counters>>, query: &Query, now: &NaiveDateTime) -> Pending {
        lines.lock().put(&("Registering request", query));
        counters.lock().record(Counter::Registered, 1);
        Pending { started: *now, after: query.after, done: false, last: None, replies: BTreeSet::new() }
    }
}

#[inline(never)]
pub fn register<'a>(slot: Slot<'a>, lines: &Arc<Mutex<Writer>>, counters: &Arc<Mutex<Counters>>, query: &Query, now: &NaiveDateTime) -> &'a mut Pending {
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
    black_box((register as *const (), plain as *const (), vacant as *const ()));
}
