//! Compiled only, never run. Type and field names are inferred from offsets and use.
#![allow(dead_code)]
use base::ema_tracker::EmaTracker;
use base::file_mod_time_tracker::FileModTimeTracker;
use base::l1_map::L1Map;
use base::{Seconds, nonnegative, seconds_since};
use chrono::NaiveDateTime;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key([u8; 20]);

/// 104 bytes with the tracker at +16 and a time at +88.
#[repr(C)]
pub struct Row {
    head: [u64; 2],
    tracker: EmaTracker,
    middle: [u64; 4],
    time: NaiveDateTime,
}

/// What to do with a key whose average exceeds `max`.
#[derive(PartialEq)]
pub enum Mode {
    Enforce,
    Ignore,
}

#[repr(C)]
pub struct Limits {
    max: f64,
    mode: Mode,
}

pub enum Reason {
    Absent,
    Stale(f64),
    High(f64),
}

type Map = L1Map<Key, Row>;

pub struct Env<'a> {
    map: &'a Map,
    file: &'a FileModTimeTracker<Limits>,
    now: &'a NaiveDateTime,
}

#[inline]
fn check(env: &Env, key: Key) -> Option<(Key, Reason)> {
    let Some(row) = env.map.get(&key) else {
        return Some((key, Reason::Absent));
    };
    let (file, now) = (env.file, env.now);
    let average = nonnegative(row.tracker.value());
    if average > file.value().max && file.value().mode == Mode::Enforce {
        return Some((key, Reason::High(average)));
    }
    let age = seconds_since(*now, row.time);
    if age > Seconds(180.) {
        return Some((key, Reason::Stale(age.0)));
    }
    None
}

/// Node #115 0x5a30130.
#[inline(never)]
pub fn classify(env: &mut &Env, key: &Key) -> Option<(Key, Reason)> {
    check(env, *key)
}

/// A second user keeps `L1Map::get` from being folded into its only caller.
#[inline(never)]
pub fn contains(map: &Map, key: &Key) -> bool {
    map.get(key).is_some()
}

fn main() {
    black_box(classify as *const ());
    black_box(contains as *const ());
}
