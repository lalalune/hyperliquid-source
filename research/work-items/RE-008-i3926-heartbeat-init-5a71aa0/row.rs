//! Independent layout probe for the initializer at node #115 0x5a71aa0.
use base::l1_map::L1Map;
use chrono::NaiveDateTime as Time;
use std::collections::BTreeSet;
use std::mem::{offset_of, size_of};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Address = [u8; 20];

#[repr(C)]
struct Ema {
    numerator: f64,
    denominator: f64,
    seconds: f64,
    last: Option<Time>,
}

#[repr(C)]
struct History {
    ema: Ema,
    previous: Option<Time>,
    start: Time,
}

#[repr(C)]
struct Latest {
    count: u64,
    seen: Time,
}

#[repr(C)]
struct Row {
    pending: Option<u64>,
    history: History,
    latest: Latest,
}

mod stats {
    use super::*;

    #[unsafe(no_mangle)]
    pub(super) fn history(time: Time) -> History {
        History {
            ema: Ema {
                numerator: 0.,
                denominator: 0.,
                seconds: 180.,
                last: None,
            },
            previous: None,
            start: time,
        }
    }
}

impl Row {
    fn new(time: Time) -> Self {
        Self {
            latest: Latest { seen: time, count: 0 },
            pending: None,
            history: stats::history(time),
        }
    }
}

#[repr(C)]
pub struct Tracker {
    fields: [u64; 41],
    map: L1Map<Address, Row>,
}

const _: () = {
    assert!(size_of::<Row>() == 104 && size_of::<Option<Row>>() == 104);
    assert!(size_of::<(Address, Row)>() == 128);
    assert!(offset_of!(Tracker, map) == 0x148);
    assert!(offset_of!(Row, history) == 16 && offset_of!(Row, latest) == 80);
    assert!(offset_of!(History, previous) == 40 && offset_of!(History, start) == 52);
    assert!(offset_of!(Latest, seen) == 8);
};

#[unsafe(no_mangle)]
pub fn populate(tracker: &mut Tracker, keys: &BTreeSet<Address>) {
    let time = chrono::Utc::now().naive_utc();
    for &key in keys {
        tracker.map.insert(key, Row::new(time));
    }
}

fn main() {
    std::hint::black_box(populate as *const ());
}
