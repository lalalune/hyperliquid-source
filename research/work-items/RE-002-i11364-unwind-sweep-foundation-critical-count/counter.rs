//! Layout probe for the node #115 count operation at 0x1545390.
//! All storage is initialized by Rust. No node memory is reinterpreted.
#![forbid(unsafe_code)]

use chrono::{NaiveDate, NaiveDateTime};
use node115_base::time::calendar_hour;
use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use std::hash::{Hash, Hasher};
use std::hint::black_box;

// The comparison reads a u32. Preserve the whole word copied by the caller's
// consumer without treating the high half as part of the source line.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Site {
    file: &'static str,
    line_slot: u64,
}

impl PartialEq for Site {
    fn eq(&self, other: &Self) -> bool {
        self.line_slot as u32 == other.line_slot as u32 && self.file == other.file
    }
}
impl Eq for Site {}

impl Hash for Site {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.file.hash(state);
        (self.line_slot as u32).hash(state);
    }
}

#[derive(Clone, Copy, Default)]
#[repr(transparent)]
struct Hour([u8; 8]);

impl PartialEq for Hour {
    fn eq(&self, other: &Self) -> bool {
        self.0[0] == other.0[0]
    }
}
impl Eq for Hour {}

impl Hash for Hour {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0[0].hash(state);
    }
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    site: Site,
    hour: Hour,
}

type Table = FxHashMap<Key, (NaiveDate, u64)>;

#[derive(Default)]
pub struct Counts {
    slots: Table,
}

impl Counts {
    #[inline(always)]
    fn record(&mut self, site: &Site, time: &NaiveDateTime) -> u64 {
        let hour = calendar_hour(time);
        let mut key = Key {
            site: *site,
            hour: Hour::default(),
        };
        key.hour.0[0] = hour;
        let slot = self.slots.entry(key).or_insert((time.date(), 0));
        let date = time.date();
        if slot.0 != date {
            *slot = (date, 0);
        }
        slot.1 = slot.1.saturating_add(1);
        slot.1
    }
}

#[repr(C)]
pub struct State {
    init: fn() -> Counts,
    prefix: [u64; 8],
    table: Mutex<Option<Counts>>,
}

#[inline(never)]
pub fn count(args: (&Site, &NaiveDateTime, &State)) -> (u64, u64) {
    let (site, time, state) = args;
    let mut guard = state.table.lock();
    let table = guard.get_or_insert_with(state.init);
    (0, table.record(site, time))
}

#[inline(never)]
pub fn init() -> Counts {
    Counts::default()
}

#[inline(never)]
pub fn retain() {
    black_box(count as *const ());
    black_box(init as *const ());
    black_box(Table::try_reserve as *const ());
    black_box(FxHashMap::<Site, u32>::try_reserve as *const ());
    black_box(FxHashMap::<u64, String>::try_reserve as *const ());
    black_box(FxHashMap::<Site, String>::try_reserve as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_base::{crit_msg::CriticalMessageCounts, lock_id::CodeLocation};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn at(day: u32, hour: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2024, 2, day)
            .unwrap()
            .and_hms_opt(hour, 59, 59)
            .unwrap()
    }

    #[test]
    fn layout_and_padding() {
        assert_eq!(std::mem::offset_of!(State, table), 72);
        assert_eq!(std::mem::offset_of!(Key, hour), 24);
        assert_eq!(std::mem::size_of::<(Key, (NaiveDate, u64))>(), 48);
        let site = Site {
            file: "a",
            line_slot: 11,
        };
        let time = at(29, 23);
        let mut counts = Counts::default();
        let key = Key {
            site,
            hour: Hour([23, 1, 2, 3, 4, 5, 6, 7]),
        };
        counts.slots.insert(key, (time.date(), u64::MAX - 1));
        let high = Site {
            line_slot: u64::MAX << 32 | 11,
            ..site
        };
        assert_eq!(counts.record(&high, &time), u64::MAX);
        assert_eq!(counts.record(&site, &time), u64::MAX);
        assert_eq!(counts.record(&high, &at(28, 23)), 1);
        assert_eq!(counts.slots.len(), 1);
    }

    #[test]
    fn count_matches_base_across_growth_and_date_changes() {
        static INITS: AtomicUsize = AtomicUsize::new(0);
        let state = State {
            init: || {
                INITS.fetch_add(1, Ordering::Relaxed);
                init()
            },
            prefix: [0; 8],
            table: Mutex::new(None),
        };
        let mut reference = CriticalMessageCounts::default();
        for (day, hour) in [(28, 0), (28, 23), (28, 0), (29, 0), (28, 23), (28, 0)] {
            let now = at(day, hour);
            for file in [
                "",
                "a",
                "12345678",
                "0123456789abcdef",
                "0123456789abcdefg",
                "a file name with several more than thirty-two bytes",
            ] {
                for line in (0..128).chain([u32::MAX, 0]) {
                    let expected = reference.record(CodeLocation { fln: file, line }, &now);
                    let site = Site {
                        file,
                        line_slot: u64::from(line),
                    };
                    assert_eq!(count((&site, &now, &state)), (0, expected));
                }
            }
        }
        assert_eq!(INITS.load(Ordering::Relaxed), 1);
        assert_eq!(
            state.table.lock().as_ref().unwrap().slots.len(),
            6 * 2 * 129
        );
    }
}
