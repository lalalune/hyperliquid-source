// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use chrono::{NaiveDate, NaiveDateTime};
use parking_lot::Mutex;
use site_hash::FxHashMap;
use std::hint::black_box;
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
    #[cfg(not(borrow))]
    let site = *site;
    (0, table.record(site, time))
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}
use hour::calendar_hour;
use site_hash::FxHashMap as HashMap;

/// State protected by the lazy `crit_msg_n_occurrences` mutex.
#[derive(Default)]
pub struct CriticalMessageCounts {
    slots: HashMap<(CodeLocation, u8), (NaiveDate, u64)>,
}

impl CriticalMessageCounts {
    /// Count this event, including events below the caller's reporting threshold.
    /// Each hour keeps its own last date. A change in either date direction
    /// restarts only the selected slot.
    #[inline(always)]
    pub fn record(
        &mut self,
        #[cfg(not(borrow))] site: CodeLocation,
        #[cfg(borrow)] site: &CodeLocation,
        time: &NaiveDateTime,
    ) -> u64 {
        #[cfg(not(borrow))]
        let key = (site, calendar_hour(time));
        #[cfg(borrow)]
        let key = {
            let hour = calendar_hour(time);
            (*site, hour)
        };
        #[cfg(lazy)]
        let slot = self.slots.entry(key).or_insert_with(|| (time.date(), 0));
        let date = time.date();
        #[cfg(not(lazy))]
        let slot = self.slots.entry(key).or_insert((date, 0));
        if slot.0 != date {
            *slot = (date, 0);
        }
        slot.1 = slot.1.saturating_add(1);
        slot.1
    }
}
