#[path = "../../../../src/info-api/src/role_cache.rs"]
mod role_cache;
use role_cache::{admit, Admission, CachedRole, CalendarTime};

fn main() {
    let now = CalendarTime {
        date: 1,
        second_of_day: 3600,
        nanosecond: 5,
    };
    for (date, second_of_day, nanosecond) in [
        (1, 3600, 6),
        (1, 3700, 5),
        (1, 7200, 5),
        (2, 0, 0),
        (1, 3600, 5),
        (1, 3480, 6),
        (1, 3480, 5),
        (1, 3480, 4),
        (1, 3479, 0),
    ] {
        let time = CalendarTime {
            date,
            second_of_day,
            nanosecond,
        };
        for count in [0, 60, 61, u64::MAX] {
            let hit = CachedRole {
                role: (),
                time,
                count,
            };
            let decision = admit(Some(hit), now, |t, delta| {
                Some(CalendarTime {
                    second_of_day: t.second_of_day + delta,
                    ..t
                })
            });
            let (kind, carried) = match decision {
                Admission::Reuse(()) => ("reuse", count),
                Admission::Refresh { count } => ("refresh", count),
            };
            println!("{date} {second_of_day} {nanosecond} {count} {kind} {carried}");
        }
    }
}
