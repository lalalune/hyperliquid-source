use admission::{admission::Admission, PackedTime, Window};
use chrono::{Datelike, NaiveDateTime, Timelike};
use std::num::NonZeroU64;
use window::{advance, Counter};

fn packed(t: NaiveDateTime) -> PackedTime {
    PackedTime {
        year_ordinal_flags: (t.year() as u32) << 13 | t.ordinal() << 4,
        seconds: t.num_seconds_from_midnight(),
        nanos: t.nanosecond(),
    }
}

fn main() {
    let mut cases = 0;
    for start in [0, 2_000_000_000_000i64, -86400000, 4_294_967_295] {
        let time = |ms| {
            chrono::DateTime::from_timestamp_millis(start + ms)
                .unwrap()
                .naive_utc()
        };
        for width in [[60000, 60000], [1, 1 << 33], [59999, 120000]] {
            for limit in [[2, 2], [0, 1], [1, u64::MAX]] {
                for count in [0, u64::MAX - 1] {
                    let mut actual = [Window {
                        count,
                        time: packed(time(0)),
                    }; 2];
                    let mut model = [0, 1].map(|_| Counter {
                        count,
                        saved: time(0),
                    });
                    let (mut entry, mut total) = (0, u64::MAX - 1);
                    let mut charged = 0;
                    for ms in [120000, 120000, 60000, 120000, 119999, -1, 0, 180000] {
                        let t = time(ms);
                        let bits = [0, 1].map(|i| {
                            advance(
                                &mut model[i],
                                &t,
                                NonZeroU64::new(width[i]).unwrap(),
                                limit[i],
                            )
                        });
                        let allow = bits[0] | bits[1];
                        let got = Admission {
                            windows: &mut actual,
                            entry_count: &mut entry,
                            state_count: &mut total,
                        }
                        .apply(packed(t), width, limit)
                        .unwrap();
                        charged += u64::from(allow);
                        assert_eq!(got, allow);
                        assert_eq!(
                            (entry, total),
                            (charged, (u64::MAX - 1).saturating_add(charged))
                        );
                        for i in 0..2 {
                            assert_eq!(actual[i].count, model[i].count);
                            assert_eq!(actual[i].time, packed(model[i].saved));
                        }
                        if cases < 4 {
                            println!(
                                "ms={ms} allowed={got} counts={:?} charged={charged}",
                                actual.map(|w| w.count)
                            );
                        }
                        cases += 1;
                    }
                }
            }
        }
    }
    println!("paired transitions {cases} passed");
}
