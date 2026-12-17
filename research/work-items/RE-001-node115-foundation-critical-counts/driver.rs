#![forbid(unsafe_code)]
use chrono::{NaiveDate, NaiveDateTime};
use lock_id::CodeLocation;
use node115_base::{lock_id, time};
use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use std::hint::black_box;
mod crit_msg;
use crit_msg::CriticalMessageCounts;
#[repr(C)]
pub struct State {
    init: fn() -> CriticalMessageCounts,
    prefix: [u64; 8],
    table: Mutex<Option<CriticalMessageCounts>>,
}
#[inline(never)]
pub fn count(args: (&CodeLocation, &NaiveDateTime, &State)) -> (u64, u64) {
    let (site, time, state) = args;
    let mut guard = state.table.lock();
    let table = guard.get_or_insert_with(state.init);
    (0, table.record(*site, time))
}
#[inline(never)]
pub fn init() -> CriticalMessageCounts {
    CriticalMessageCounts::default()
}
type Table = FxHashMap<(CodeLocation, u8), (NaiveDate, u64)>;
#[inline(never)]
pub fn retain() {
    black_box(count as *const ());
    black_box(init as *const ());
    // Keep the reserve path shared across key and value layouts.
    black_box(Table::try_reserve as *const ());
    black_box(FxHashMap::<CodeLocation, u32>::try_reserve as *const ());
    black_box(FxHashMap::<u64, String>::try_reserve as *const ());
    black_box(FxHashMap::<CodeLocation, String>::try_reserve as *const ());
}

#[test]
fn operation_initializes_once_and_counts_every_call() {
    use std::sync::atomic::{AtomicU32, Ordering};

    static INITS: AtomicU32 = AtomicU32::new(0);
    let state = State {
        init: || {
            INITS.fetch_add(1, Ordering::Relaxed);
            init()
        },
        prefix: [0; 8],
        table: Mutex::new(None),
    };
    let site = CodeLocation { fln: "a", line: 3 };
    for i in 1..=256 {
        let t = time::from_unix_millis(i).unwrap();
        assert_eq!(count((&site, &t, &state)), (0, i));
    }
    assert_eq!(INITS.load(Ordering::Relaxed), 1);
}
