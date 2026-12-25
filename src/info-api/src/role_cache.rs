//! Reuse rule of the user-role cache (`abci_state_info_handler.rs:628`, node #115 `0x2969e50`).
//!
//! A cached role is reused only when its count is above 60 and its two-minute expiry is later
//! than the request clock. A refresh keeps the count only within the same
//! calendar hour.

/// Seconds an entry stays fresh (immediate at `0x296a146`).
pub const FRESH_SECONDS: u32 = 120;
/// Entries with this count or less are always refreshed (`0x296a236`, `0x296a24b`).
pub const BUSY_COUNT: u64 = 60;

/// Calendar time in the node's field order, which is also its comparison order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CalendarTime {
    /// Packed year, ordinal and year flags, in descending bit order.
    pub date: i32,
    pub second_of_day: u32,
    pub nanosecond: u32,
}

// The low nibble encodes the weekday cycle (1..=7) and a common-year bit.
// Generate the cycle at compile time, starting with year zero.
const fn year_flags() -> [u8; 400] {
    let mut flags = [0; 400];
    let mut weekday = 4;
    let mut year = 0;
    while year < flags.len() {
        let leap = year % 4 == 0 && (year % 100 != 0 || year == 0);
        flags[year] = weekday | if leap { 0 } else { 8 };
        weekday = (weekday + leap as u8) % 7 + 1;
        year += 1;
    }
    flags
}

const YEAR_FLAGS: [u8; 400] = year_flags();

impl CalendarTime {
    /// The fallback when a sum leaves the calendar (`.rodata` `0x4679d0`).
    pub const MAX: Self = Self {
        date: 0x7fff_d6de,
        second_of_day: 86_399,
        nanosecond: 999_999_999,
    };

    /// Packed date one day after a valid cached timestamp, or None beyond MAX.
    /// This is the one-day carry case of the date call at 0x296a1c8.
    pub fn next_date(self) -> Option<i32> {
        let ordinal = (self.date >> 4) & 0x1ff;
        let days = 366 - ((self.date >> 3) & 1);
        if ordinal < days {
            return Some(self.date + 16);
        }
        let year = (self.date >> 13) + 1;
        if year > Self::MAX.date >> 13 {
            return None;
        }
        let flags = YEAR_FLAGS[year.rem_euclid(400) as usize];
        Some((year << 13) | 16 | i32::from(flags))
    }

    /// Expiry of a valid cached clock reading before the MAX fallback.
    pub fn checked_expiry(self) -> Option<Self> {
        // Positive whole seconds consume the leap-second marker (0x162aa0c).
        let nanosecond = self.nanosecond % 1_000_000_000;
        let total = self.second_of_day + FRESH_SECONDS;
        let date = if total >= 86_400 {
            self.next_date()?
        } else {
            self.date
        };
        Some(Self {
            date,
            second_of_day: total % 86_400,
            nanosecond,
        })
    }

    fn same_hour(self, other: Self) -> bool {
        self.date == other.date && self.second_of_day / 3_600 == other.second_of_day / 3_600
    }
}

/// One cache entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CachedRole<R> {
    pub role: R,
    pub time: CalendarTime,
    pub count: u64,
}

/// What a request does with the cache entry it found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission<R> {
    Reuse(R),
    /// Query the role again, then store it with [`refreshed`].
    Refresh {
        count: u64,
    },
}

/// Apply the node's two-minute reuse rule to valid packed calendar readings.
pub fn admit_at<R>(cached: Option<CachedRole<R>>, now: CalendarTime) -> Admission<R> {
    admit(cached, now, |time, _| time.checked_expiry())
}

/// Decides between the cached role and a refresh.
///
/// `add_seconds` is the calendar sum; `None` means the result is not representable.
pub fn admit<R>(
    cached: Option<CachedRole<R>>,
    now: CalendarTime,
    add_seconds: impl FnOnce(CalendarTime, u32) -> Option<CalendarTime>,
) -> Admission<R> {
    let Some(CachedRole { role, time, count }) = cached else {
        return Admission::Refresh { count: 0 };
    };
    let expiry = add_seconds(time, FRESH_SECONDS).unwrap_or(CalendarTime::MAX);
    // At 0x296a21b..0x296a25c only expiry is compared with the request
    // clock. A clock rollback can therefore extend reuse.
    if expiry > now && count > BUSY_COUNT {
        return Admission::Reuse(role);
    }
    Admission::Refresh {
        count: if now.same_hour(time) { count } else { 0 },
    }
}

/// Entry written after a refresh. `now` is the time read before the query ran; the count saturates
/// (`0x2a5d2ff`).
pub fn refreshed<R>(role: R, now: CalendarTime, count: u64) -> CachedRole<R> {
    CachedRole {
        role,
        time: now,
        count: count.saturating_add(1),
    }
}

/// Defined prefix of a cache value. The remaining seven bytes of the
/// 48-byte native copy have no established meaning.
pub type RoleRecord = [u8; 41];

fn peeked(record: RoleRecord) -> Option<CachedRole<[u8; 21]>> {
    // The miss branch at 0x2969f1a precedes all clock and count reads.
    if record[20] == 5 {
        return None;
    }
    Some(CachedRole {
        count: u64::from_le_bytes(record[..8].try_into().unwrap()),
        time: CalendarTime {
            date: i32::from_le_bytes(record[8..12].try_into().unwrap()),
            second_of_day: u32::from_le_bytes(record[12..16].try_into().unwrap()),
            nanosecond: u32::from_le_bytes(record[16..20].try_into().unwrap()),
        },
        role: record[20..].try_into().unwrap(),
    })
}

impl CachedRole<[u8; 21]> {
    /// Fields assembled at 0x2a5d2d1..0x2a5d328 for the cache insert.
    pub fn record(&self) -> RoleRecord {
        let mut bytes = [0; 41];
        bytes[..8].copy_from_slice(&self.count.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.time.date.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.time.second_of_day.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.time.nanosecond.to_le_bytes());
        bytes[20..].copy_from_slice(&self.role);
        bytes
    }
}

/// User-role request on valid clocks and opaque 21-byte role values.
/// The lookup represents tag 5 as Poll::Pending, never as a ready role.
/// The caller supplies the request clock and the cache and state operations.
pub async fn user_role<F: std::future::Future<Output = [u8; 21]>>(
    key: [u8; 20],
    now: CalendarTime,
    peek: impl FnOnce([u8; 20]) -> RoleRecord,
    lookup: impl FnOnce([u8; 20]) -> F,
    update: impl FnOnce([u8; 20], RoleRecord),
) -> [u8; 21] {
    match admit_at(peeked(peek(key)), now) {
        Admission::Reuse(role) => role,
        Admission::Refresh { count } => {
            let role = lookup(key).await;
            update(key, refreshed(role, now, count).record());
            role
        }
    }
}

type User = [u8; 20];

struct Entry {
    value: RoleRecord,
    newer: Option<User>,
    older: Option<User>,
}

#[derive(Default)]
struct Entries {
    by_user: std::collections::HashMap<User, Entry>,
    newest: Option<User>,
    oldest: Option<User>,
}

impl Entries {
    fn detach(&mut self, key: User) -> RoleRecord {
        let entry = self.by_user.remove(&key).unwrap();
        if let Some(newer) = entry.newer {
            self.by_user.get_mut(&newer).unwrap().older = entry.older;
        } else {
            self.newest = entry.older;
        }
        if let Some(older) = entry.older {
            self.by_user.get_mut(&older).unwrap().newer = entry.newer;
        } else {
            self.oldest = entry.newer;
        }
        entry.value
    }
}

/// Role cache with recency determined by writes (0x24a61a0 and 0x24a5e80).
/// Models successful shared reads and exclusive updates, excluding lock
/// instrumentation, poisoning and native storage layout.
pub struct RoleCache {
    capacity: std::num::NonZeroUsize,
    entries: std::sync::RwLock<Entries>,
}

/// Both #115 info handler initializers (0x2aed81a and 0x2cb8e3a)
/// request this many users, independently of the backing table's slack.
impl Default for RoleCache {
    fn default() -> Self {
        let capacity = std::num::NonZeroUsize::new(2_000_000).unwrap();
        Self {
            capacity,
            entries: std::sync::RwLock::new(Entries {
                by_user: std::collections::HashMap::with_capacity(capacity.get()),
                ..Entries::default()
            }),
        }
    }
}

impl RoleCache {
    pub fn new(capacity: std::num::NonZeroUsize) -> Self {
        Self {
            capacity,
            entries: Default::default(),
        }
    }

    /// Even a busy hit leaves the entry in its current eviction position.
    pub fn peek(&self, key: User) -> Option<RoleRecord> {
        let entries = self.entries.read().unwrap();
        entries.by_user.get(&key).map(|entry| entry.value)
    }

    /// Returns the previous record for this user only. A capacity eviction
    /// is invisible to the caller. Stored role tags must be in 0..=4.
    pub fn put(&self, key: User, value: RoleRecord) -> Option<RoleRecord> {
        let mut entries = self.entries.write().unwrap();
        let previous = if entries.by_user.contains_key(&key) {
            Some(entries.detach(key))
        } else {
            if entries.by_user.len() == self.capacity.get() {
                let oldest = entries.oldest.unwrap();
                entries.detach(oldest);
            }
            None
        };
        let older = entries.newest;
        if let Some(head) = older {
            entries.by_user.get_mut(&head).unwrap().newer = Some(key);
        } else {
            entries.oldest = Some(key);
        }
        entries.by_user.insert(
            key,
            Entry {
                value,
                newer: None,
                older,
            },
        );
        entries.newest = Some(key);
        previous
    }

    /// The read guard ends before polling the ledger. A resumed request
    /// writes the count and time from its own admission, without re-peeking.
    pub async fn request<F: std::future::Future<Output = [u8; 21]>>(
        &self,
        key: User,
        now: CalendarTime,
        lookup: impl FnOnce(User) -> F,
    ) -> [u8; 21] {
        user_role(
            key,
            now,
            |user| {
                self.peek(user).unwrap_or_else(|| {
                    let mut missing = [0; 41];
                    missing[20] = 5;
                    missing
                })
            },
            lookup,
            |user, record| {
                self.put(user, record);
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn at(date: i32, second_of_day: u32, nanosecond: u32) -> CalendarTime {
        CalendarTime {
            date,
            second_of_day,
            nanosecond,
        }
    }

    fn entry(count: u64, time: CalendarTime) -> Option<CachedRole<&'static str>> {
        Some(CachedRole {
            role: "agent",
            time,
            count,
        })
    }

    #[test]
    fn missing_entry_refreshes_from_zero() {
        let result = admit(None::<CachedRole<u8>>, at(1, 0, 0), |_, _| {
            panic!("no time to add to")
        });
        assert_eq!(result, Admission::Refresh { count: 0 });
    }

    #[test]
    fn reuse_needs_more_than_sixty_requests() {
        let time = at(0x14, 3_600, 5);
        for (count, expected) in [
            (60, Admission::Refresh { count: 60 }),
            (61, Admission::Reuse("agent")),
        ] {
            assert_eq!(admit_at(entry(count, time), time), expected);
        }
    }

    #[test]
    fn entry_expires_exactly_two_minutes_after_it_was_written() {
        let cached = entry(61, at(0x14, 3_600, 5));
        assert_eq!(
            admit_at(cached, at(0x14, 3_720, 4)),
            Admission::Reuse("agent")
        );
        for now in [at(0x14, 3_720, 5), at(0x14, 3_721, 0)] {
            assert_eq!(admit_at(cached, now), Admission::Refresh { count: 61 });
        }
    }

    #[test]
    fn busy_entry_is_reused_across_midnight() {
        let cached = entry(61, at(0x14, 86_390, 0));
        assert_eq!(
            admit_at(cached, at(0x24, 109, 999_999_999)),
            Admission::Reuse("agent")
        );
        assert_eq!(
            admit_at(cached, at(0x24, 110, 0)),
            Admission::Refresh { count: 0 }
        );
    }

    #[test]
    fn rollback_still_uses_expiry_and_count() {
        let now = at(0x14, 3_600, 5);
        for (written, retained) in [
            (at(0x14, 3_600, 6), 60),
            (at(0x14, 3_700, 5), 60),
            (at(0x14, 7_200, 5), 0),
            (at(0x24, 0, 0), 0),
        ] {
            assert_eq!(admit_at(entry(61, written), now), Admission::Reuse("agent"));
            assert_eq!(
                admit_at(entry(60, written), now),
                Admission::Refresh { count: retained }
            );
        }
    }

    #[test]
    fn count_is_kept_only_within_the_same_date_and_hour() {
        let cached = entry(7, at(0x14, 7_199, 0));
        for (now, count) in [
            (at(0x14, 3_600, 0), 7),
            (at(0x14, 7_199, 9), 7),
            (at(0x14, 7_200, 0), 0),
            (at(0x24, 7_199, 0), 0),
        ] {
            assert_eq!(admit_at(cached, now), Admission::Refresh { count });
        }
    }

    #[test]
    fn unrepresentable_expiry_counts_as_the_last_time() {
        let time = at(CalendarTime::MAX.date, 86_399, 0);
        assert_eq!(admit_at(entry(61, time), time), Admission::Reuse("agent"));
        assert_eq!(
            admit_at(entry(61, time), CalendarTime::MAX),
            Admission::Refresh { count: 61 }
        );
    }

    #[test]
    fn leap_second_at_year_end_normalizes_before_comparison() {
        let written = at((366 << 4) | 4, 86_399, 1_000_000_007);
        let expiry = at((1 << 13) | 0x1e, 119, 7);
        assert_eq!(written.checked_expiry(), Some(expiry));
        let hit = entry(61, written);
        assert_eq!(admit_at(hit, expiry), Admission::Refresh { count: 0 });
        let just_before = CalendarTime {
            nanosecond: 6,
            ..expiry
        };
        assert_eq!(admit_at(hit, just_before), Admission::Reuse("agent"));
        assert_eq!(CalendarTime::MAX.checked_expiry(), None);
    }

    #[test]
    fn stored_count_saturates() {
        let now = at(1, 2, 3);
        assert_eq!(refreshed("user", now, 0).count, 1);
        assert_eq!(refreshed("user", now, u64::MAX).count, u64::MAX);
        assert_eq!(refreshed("user", now, 0).time, now);
    }
    #[test]
    fn suspended_refresh_writes_once_then_next_request_reuses() {
        use std::cell::Cell;
        use std::future::{poll_fn, Future};
        use std::task::{Context, Poll, Waker};

        let now = at(0x14, 3601, 9);
        let key = [0x55; 20];
        let old = CachedRole {
            time: now,
            role: [1; 21],
            count: 60,
        };
        let cache = Cell::new(old.record());
        let first = Cell::new(true);
        let writes = Cell::new(0);
        let mut cx = Context::from_waker(Waker::noop());
        let mut request = std::pin::pin!(user_role(
            key,
            now,
            |_| cache.get(),
            |k| {
                assert_eq!(k, key);
                poll_fn(|_| {
                    if first.replace(false) {
                        Poll::Pending
                    } else {
                        Poll::Ready([3; 21])
                    }
                })
            },
            |k, value| {
                assert_eq!(k, key);
                writes.set(writes.get() + 1);
                cache.set(value);
            },
        ));
        assert_eq!(request.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(cache.get(), old.record());
        assert_eq!(writes.get(), 0);
        assert_eq!(request.as_mut().poll(&mut cx), Poll::Ready([3; 21]));
        assert_eq!(writes.get(), 1);
        assert_eq!(&cache.get()[..8], &61u64.to_le_bytes());
        let mut hit = std::pin::pin!(user_role(
            key,
            now,
            |_| cache.get(),
            |_| async { panic!("unexpected query") },
            |_, _| panic!("unexpected update"),
        ));
        assert_eq!(hit.as_mut().poll(&mut cx), Poll::Ready([3; 21]));
    }

    #[test]
    fn suspended_request_uses_original_count_after_concurrent_replacement() {
        use std::future::{poll_fn, Future};
        use std::task::{Context, Poll, Waker};

        let cache = RoleCache::new(2.try_into().unwrap());
        let now = at(0x14, 3600, 0);
        let key = [1; 20];
        let record = |count, tag| {
            CachedRole {
                time: now,
                count,
                role: [tag; 21],
            }
            .record()
        };
        cache.put(key, record(60, 1));
        let mut cx = Context::from_waker(Waker::noop());
        let mut waited = false;
        let mut request = std::pin::pin!(cache.request(key, now, |_| poll_fn(|_| {
            if std::mem::replace(&mut waited, true) {
                Poll::Ready([2; 21])
            } else {
                Poll::Pending
            }
        })));
        assert_eq!(request.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(cache.put(key, record(90, 3)), Some(record(60, 1)));
        cache.put([2; 20], record(61, 0));
        assert_eq!(request.as_mut().poll(&mut cx), Poll::Ready([2; 21]));
        assert_eq!(cache.put([3; 20], record(61, 4)), None);
        assert_eq!(cache.peek([2; 20]), None);
        assert_eq!(cache.peek(key), Some(record(61, 2)));
        let mut hit = std::pin::pin!(cache.request(key, now, |_| async { panic!("busy hit") }));
        assert_eq!(hit.as_mut().poll(&mut cx), Poll::Ready([2; 21]));
        cache.put([4; 20], record(61, 0));
        assert_eq!(cache.peek(key), None);
    }

    #[test]
    fn cancelled_miss_does_not_evict_or_reserve_capacity() {
        use std::future::{pending, ready, Future};
        use std::task::{Context, Poll, Waker};

        let cache = RoleCache::new(1.try_into().unwrap());
        let now = at(0x14, 3600, 0);
        let mut cx = Context::from_waker(Waker::noop());
        let first = refreshed([1; 21], now, 0).record();
        cache.put([1; 20], first);
        {
            let mut miss = std::pin::pin!(cache.request([2; 20], now, |_| pending()));
            assert_eq!(miss.as_mut().poll(&mut cx), Poll::Pending);
        }
        assert_eq!(cache.peek([1; 20]), Some(first));
        assert_eq!(cache.peek([2; 20]), None);
        let mut retry = std::pin::pin!(cache.request([2; 20], now, |_| ready([4; 21])));
        assert_eq!(retry.as_mut().poll(&mut cx), Poll::Ready([4; 21]));
        assert_eq!(cache.peek([1; 20]), None);
        assert_eq!(
            cache.peek([2; 20]),
            Some(refreshed([4; 21], now, 0).record())
        );
    }
}
