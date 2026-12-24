//! Native layout of the node #115 step that finishes a decided deposit,
//! 0x44d6680. The rule follows bridge::machine::finish_deposit.
use bridge::small_map::SmallMap;
use deposit_rows::{EventKey, Pending, Time};
use std::sync::LazyLock;

pub const MIN_CREDITED_USD: u64 = 5_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub user: [u8; 20],
    pub usd: u64,
}
/// One flat 40-byte row value: amount, time, user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finished {
    pub usd: u64,
    pub time: Time,
    pub user: [u8; 20],
}
#[repr(C)]
pub struct Owner {
    pub head: [u64; 12],
    pub pending: Pending,
    pub middle: [u64; 28],
    pub finished: SmallMap<EventKey, Finished>,
    pub tail: [u64; 9],
    pub balance: u64,
    pub last_pruned: u64,
}

/// The step forces the lazy static at 0x64f01c0 and drops the reference.
/// Only its 24-byte value slot is constrained. The value is unknown.
static FORCED: LazyLock<[u64; 3]> = LazyLock::new(|| calls::forced_value());

/// The static's initializer and the overflow reporter 0x4524e40 stay external.
pub mod calls {
    use std::panic::Location;
    extern "Rust" {
        fn external_forced_value() -> [u64; 3];
        fn external_overflow(kind: u32, at: &'static Location<'static>);
    }
    #[inline(never)]
    pub fn forced_value() -> [u64; 3] {
        unsafe { external_forced_value() }
    }
    #[inline(always)]
    #[track_caller]
    pub fn overflow() {
        unsafe { external_overflow(0, Location::caller()) }
    }
}

pub mod amount {
    #[inline]
    pub fn add(a: u64, b: u64) -> u64 {
        match a.checked_add(b) {
            Some(sum) => sum,
            None => {
                crate::calls::overflow();
                a.saturating_add(b)
            }
        }
    }
}

/// Both arms check the row they return, at separate source positions.
pub mod place {
    use bridge::small_map::{Entry, OccupiedEntry, VacantEntry};

    pub fn insert_entry<K: Ord, V>(entry: VacantEntry<'_, K, V>, value: V) -> OccupiedEntry<'_, K, V> {
        match entry {
            VacantEntry::Flat { rows, index, key } => {
                rows.insert(index, (key, value));
                OccupiedEntry::Flat { rows, index }
            }
            VacantEntry::Tree(entry) => OccupiedEntry::Tree(entry.insert_entry(value)),
        }
    }
    pub fn get_mut<'a, K: Ord, V>(entry: &'a mut OccupiedEntry<'_, K, V>) -> &'a mut V {
        match entry {
            OccupiedEntry::Flat { rows, index } => {
                let index = *index;
                &mut rows[index].1
            }
            OccupiedEntry::Tree(entry) => entry.get_mut(),
        }
    }
    /// Returns whether the key was new. A present row stays unchanged.
    #[inline]
    pub fn insert_new<K: Ord, V>(entry: Entry<'_, K, V>, value: V) -> bool {
        match entry {
            Entry::Occupied(ref entry) => {
                let _ = match entry {
                    OccupiedEntry::Flat { index, rows } => {
                        let index = *index;
                        &rows[index].1
                    }
                    OccupiedEntry::Tree(entry) => entry.get(),
                };
                false
            }
            Entry::Vacant(entry) => {
                let _ = (get_mut(&mut insert_entry(entry, value)),);
                true
            }
        }
    }
}

impl Owner {
    /// Returns whether the deposit is credited.
    #[no_mangle]
    pub fn finish_deposit(&mut self, event: EventKey, report: &Report, now: &Time) -> bool {
        let value = Finished { user: report.user, usd: report.usd, time: *now };
        if !place::insert_new(self.finished.entry(event), value) {
            return false;
        }
        self.pending.push_back((*now, event));
        if event.block_number <= self.last_pruned {
            return false;
        }
        let _ = &*FORCED;
        if report.usd < MIN_CREDITED_USD {
            return false;
        }
        self.balance = amount::add(self.balance, report.usd);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deposit_rows::Event;
    use std::cell::Cell;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{offset_of, size_of};

    thread_local!(static OVERFLOWS: Cell<u32> = const { Cell::new(0) });
    #[no_mangle]
    fn external_forced_value() -> [u64; 3] {
        [0; 3]
    }
    #[no_mangle]
    fn external_overflow(kind: u32, _: &'static std::panic::Location<'static>) {
        assert_eq!(kind, 0);
        OVERFLOWS.set(OVERFLOWS.get() + 1);
    }

    const NOW: Time = Time(1, 2, 3);
    fn key(block_number: u64) -> EventKey {
        EventKey { block_number, t: 2, event: Event::Deposit, log_index: 3, tx_hash: [9; 32] }
    }
    fn owner(finished: SmallMap<EventKey, Finished>) -> Owner {
        Owner { head: [0; 12], pending: VecDeque::new(), middle: [0; 28], finished, tail: [0; 9], balance: 1, last_pruned: 7 }
    }
    fn tree() -> SmallMap<EventKey, Finished> {
        let old = Finished { usd: 1, time: Time(0, 0, 0), user: [0; 20] };
        SmallMap::Tree((100..140).map(|b| (key(b), old)).collect::<BTreeMap<_, _>>())
    }
    fn report(usd: u64) -> Report {
        Report { user: [7; 20], usd }
    }

    #[test]
    fn native_layout() {
        assert_eq!((offset_of!(Report, usd), offset_of!(Report, user)), (0, 8));
        assert_eq!((offset_of!(Finished, usd), offset_of!(Finished, time), offset_of!(Finished, user)), (0, 8, 0x14));
        assert_eq!((size_of::<Finished>(), size_of::<(Time, EventKey)>()), (0x28, 0x50));
        assert_eq!((offset_of!(Owner, pending), offset_of!(Owner, finished)), (0x60, 0x160));
        assert_eq!((offset_of!(Owner, balance), offset_of!(Owner, last_pruned)), (0x1c8, 0x1d0));
    }
    #[test]
    fn a_new_deposit_is_stored_queued_and_credited_once() {
        for map in [SmallMap::Flat(VecDeque::new()), tree()] {
            let mut o = owner(map);
            assert!(o.finish_deposit(key(8), &report(5_000_000), &NOW));
            let row = o.finished.iter().find(|r| *r.0 == key(8)).unwrap();
            assert_eq!(*row.1, Finished { usd: 5_000_000, time: NOW, user: [7; 20] });
            assert!(!o.finish_deposit(key(8), &report(9_000_000), &Time(4, 5, 6)));
            assert_eq!((o.balance, o.pending), (5_000_001, VecDeque::from([(NOW, key(8))])));
        }
    }
    #[test]
    fn small_and_pruned_deposits_are_queued_without_credit() {
        let mut o = owner(SmallMap::Flat(VecDeque::new()));
        assert!(!o.finish_deposit(key(8), &report(4_999_999), &NOW));
        assert!(!o.finish_deposit(key(7), &report(5_000_000), &NOW));
        assert_eq!((o.balance, o.pending.len(), o.finished.len()), (1, 2, 2));
    }
    #[test]
    fn overflow_is_reported_then_saturates() {
        let mut o = owner(SmallMap::Flat(VecDeque::new()));
        assert!(o.finish_deposit(key(8), &report(u64::MAX - 1), &NOW));
        assert_eq!((o.balance, OVERFLOWS.get()), (u64::MAX, 0));
        assert!(o.finish_deposit(key(9), &report(5_000_000), &NOW));
        assert_eq!((o.balance, OVERFLOWS.get()), (u64::MAX, 1));
    }
}
