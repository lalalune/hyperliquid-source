use stamp_writer::Stamp;
use state_cutoff::{cutoff, diagnostic, expired};

fn main() {
    let tables = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let (starts, flags) = tables.split_at(401);
    let length = |y: i32| {
        let i = y.rem_euclid(400) as usize;
        365 + u32::from(starts[i + 1] - starts[i])
    };
    let pack = |y: i32, day: u32| {
        ((y as u32) << 13) | day << 4 | u32::from(flags[y.rem_euclid(400) as usize])
    };
    let mut count = 0;
    for y in -262143..=262142 {
        let last = length(y);
        let first = if (0..400).contains(&y) { 1 } else { last };
        for day in first..=last {
            let state = Stamp {
                date: pack(y, day),
                clock: [85800, 1234567890],
            };
            let out = cutoff(&state);
            let expected = if day < last {
                pack(y, day + 1)
            } else if y == 262142 {
                pack(y, last)
            } else {
                pack(y + 1, 1)
            };
            assert_eq!(out.date, expected);
            assert_eq!(
                out.clock,
                if y == 262142 {
                    [86399, 999999999]
                } else {
                    [0, 234567890]
                }
            );
            assert!(expired(&state, &out).is_none());
            assert!(
                expired(
                    &state,
                    &Stamp {
                        date: out.date,
                        clock: [out.clock[0], out.clock[1] - 1]
                    }
                )
                .is_none()
            );
            let later = Stamp {
                date: out.date,
                clock: [out.clock[0], out.clock[1] + 1],
            };
            assert!(std::ptr::eq(expired(&state, &later).unwrap(), &state));
            if y < 262142 {
                assert!(
                    expired(
                        &state,
                        &Stamp {
                            date: out.date,
                            clock: [1, 0]
                        }
                    )
                    .is_some()
                );
                assert!(
                    expired(
                        &state,
                        &Stamp {
                            date: state.date,
                            clock: [86399, 999999999]
                        }
                    )
                    .is_none()
                );
            }
            count += 1;
        }
    }
    println!("{count} date transitions including a 400-year cycle and all supported year ends");
    let state = Stamp {
        date: pack(2024, 366),
        clock: [85799, 999999999],
    };
    let out = cutoff(&state);
    assert_eq!((out.date, out.clock), (state.date, [86399, 999999999]));
    let mut text = String::new();
    diagnostic(&state, &mut (&mut text as &mut dyn std::fmt::Write)).unwrap();
    println!("{text}");
    // Invalid common bit forces the slow path a day early in a leap year.
    let bad = Stamp {
        date: pack(2024, 365) | 8,
        clock: [85800, 0],
    };
    assert_eq!(cutoff(&bad).date, pack(2024, 366));
    let raw = Stamp {
        date: pack(2023, 365) & !8,
        clock: [85800, 0],
    };
    assert_eq!(cutoff(&raw).date, pack(2023, 366) & !8);
    std::panic::set_hook(Box::new(|_| {}));
    assert!(
        std::panic::catch_unwind(|| cutoff(&Stamp {
            date: 4,
            clock: [0, 0]
        }))
        .is_err()
    );
    println!("same-day, malformed flags and cycle-zero underflow passed");
}
