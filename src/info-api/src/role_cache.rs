//! Reuse rule of the user-role cache (`abci_state_info_handler.rs:628`, node #115 `0x2969e50`).
//!
//! A cached role is reused only when its count is above 60 and it was written less than two minutes
//! ago. Any other request refreshes the entry. The refresh keeps the count only within the same
//! calendar hour.

/// Seconds an entry stays fresh (immediate at `0x296a146`).
pub const FRESH_SECONDS: u32 = 120;
/// Entries with this count or less are always refreshed (`0x296a236`, `0x296a24b`).
pub const BUSY_COUNT: u64 = 60;

/// Calendar time in the node's field order, which is also its comparison order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CalendarTime {
    /// Packed calendar date; only its order and equality matter here.
    pub date: i32,
    pub second_of_day: u32,
    pub nanosecond: u32,
}

impl CalendarTime {
    /// The fallback when a sum leaves the calendar (`.rodata` `0x4679d0`).
    pub const MAX: Self = Self {
        date: 0x7fff_d6de,
        second_of_day: 86_399,
        nanosecond: 999_999_999,
    };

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
    // An entry written in the future (clock stepped back after the
    // refresh, or a corrupt stored time) has not been fresh for any
    // elapsed time yet: `expiry > now` alone would reuse it until
    // its future expiry, however far ahead that is. Require the
    // write time to have been reached before reusing.
    if time <= now && expiry > now && count > BUSY_COUNT {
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

    // Enough calendar for these tests: the packed date of the next day is one higher.
    fn add(time: CalendarTime, seconds: u32) -> Option<CalendarTime> {
        let total = time.second_of_day + seconds;
        Some(at(
            time.date + (total / 86_400) as i32,
            total % 86_400,
            time.nanosecond,
        ))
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
        let time = at(1, 3_600, 5);
        for (count, expected) in [
            (60, Admission::Refresh { count: 60 }),
            (61, Admission::Reuse("agent")),
        ] {
            assert_eq!(admit(entry(count, time), time, add), expected);
        }
    }

    #[test]
    fn entry_expires_exactly_two_minutes_after_it_was_written() {
        let cached = entry(61, at(1, 3_600, 5));
        assert_eq!(
            admit(cached, at(1, 3_720, 4), add),
            Admission::Reuse("agent")
        );
        for now in [at(1, 3_720, 5), at(1, 3_721, 0)] {
            assert_eq!(admit(cached, now, add), Admission::Refresh { count: 61 });
        }
    }

    #[test]
    fn busy_entry_is_reused_across_midnight() {
        let cached = entry(61, at(1, 86_390, 0));
        assert_eq!(
            admit(cached, at(2, 109, 999_999_999), add),
            Admission::Reuse("agent")
        );
        assert_eq!(
            admit(cached, at(2, 110, 0), add),
            Admission::Refresh { count: 0 }
        );
    }

    #[test]
    fn future_dated_entry_is_refreshed_not_reused() {
        // Written an hour ahead of `now`: expiry is still in the
        // future and the count is busy, but no fresh time has
        // elapsed since the write, so the role is queried again.
        // The count is kept only when the future write falls in
        // the same calendar hour as `now`, as for an expired entry.
        assert_eq!(
            admit(entry(61, at(1, 7_200, 0)), at(1, 3_600, 0), add),
            Admission::Refresh { count: 0 }
        );
        assert_eq!(
            admit(entry(61, at(1, 3_700, 0)), at(1, 3_600, 0), add),
            Admission::Refresh { count: 61 }
        );
        // An entry written exactly now is still fresh and reused.
        assert_eq!(
            admit(entry(61, at(1, 3_600, 0)), at(1, 3_600, 0), add),
            Admission::Reuse("agent")
        );
    }

    #[test]
    fn count_is_kept_only_within_the_same_date_and_hour() {
        let cached = entry(7, at(1, 7_199, 0));
        for (now, count) in [
            (at(1, 3_600, 0), 7),
            (at(1, 7_199, 9), 7),
            (at(1, 7_200, 0), 0),
            (at(2, 7_199, 0), 0),
        ] {
            assert_eq!(admit(cached, now, add), Admission::Refresh { count });
        }
    }

    #[test]
    fn unrepresentable_expiry_counts_as_the_last_time() {
        let time = at(CalendarTime::MAX.date, 86_399, 0);
        assert_eq!(
            admit(entry(61, time), time, |_, _| None),
            Admission::Reuse("agent")
        );
        assert_eq!(
            admit(entry(61, time), CalendarTime::MAX, |_, _| None),
            Admission::Refresh { count: 61 }
        );
    }

    #[test]
    fn stored_count_saturates() {
        let now = at(1, 2, 3);
        assert_eq!(refreshed("user", now, 0).count, 1);
        assert_eq!(refreshed("user", now, u64::MAX).count, u64::MAX);
        assert_eq!(refreshed("user", now, 0).time, now);
    }
}
