use stamp_subtract::subtract;
use stamp_writer::Stamp;

const UNIT: i128 = 1_000_000_000;
const DAY: i128 = 86400 * UNIT;
fn main() {
    let t = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let start = |y: usize| 365 * y + usize::from(t[y]);
    let mut dates = Vec::new();
    for y in 0..400 {
        for ordinal in 1..=start(y + 1) - start(y) {
            dates.push(((y as u32) << 13) | ((ordinal as u32) << 4) | t[401 + y] as u32);
        }
    }
    let date = |d: i128| {
        let cycle = d.div_euclid(146097);
        let raw = dates[d.rem_euclid(146097) as usize];
        let year = cycle * 400 + i128::from(raw >> 13);
        if (-262143..=262142).contains(&year) {
            ((year as u32) << 13) | (raw & 8191)
        } else {
            0
        }
    };
    let sentinel = [123456, 234567];
    let mut n = 0;
    let mut check = |day: i128, clock: [u32; 2], seconds: i64, residue: i32| {
        let input = Stamp {
            date: date(day),
            clock,
        };
        assert_ne!(input.date, 0);
        let mut out = Stamp {
            date: 42,
            clock: sentinel,
        };
        subtract(&mut out, &input, seconds, residue);
        let ns = (i128::from(clock[0]) - i128::from(seconds)) * UNIT + i128::from(clock[1])
            - i128::from(residue);
        let expected = date(day + ns.div_euclid(DAY));
        let time = ns.rem_euclid(DAY);
        assert_eq!(out.date, expected);
        assert_eq!(
            out.clock,
            if expected == 0 {
                sentinel
            } else {
                [(time / UNIT) as u32, (time % UNIT) as u32]
            }
        );
        n += 1;
    };
    for day in 0..146097 {
        for (clock, s, r) in [
            ([0, 0], 1, 0),
            ([0, 0], 0, 1),
            ([86399, 999999999], -1, 999999999),
            ([43200, 1], -86401, 2),
            ([1, 0], 86400, 999999999),
        ] {
            check(day, clock, s, r);
        }
    }
    for day in [
        -656 * 146097 + start(257) as i128,
        655 * 146097 + start(143) as i128 - 1,
    ] {
        for s in [
            -1,
            1,
            i64::MAX / 1000,
            -(i64::MAX / 1000),
            2147483648 * 86400,
            -2147483648 * 86400,
            2147483649 * 86400,
        ] {
            for clock in [[0, 0], [86399, 999999999]] {
                check(day, clock, s, 0);
            }
        }
    }
    let input = Stamp {
        date: date(0),
        clock: [86399, 1500000000],
    };
    let mut out = Stamp {
        date: 0,
        clock: sentinel,
    };
    for (s, r, expected) in [
        (1, 0, [86399, 500000000]),
        (0, 500000001, [86399, 999999999]),
        (-1, 500000001, [86399, 1999999999]),
    ] {
        subtract(&mut out, &input, s, r);
        assert_eq!((out.date, out.clock), (input.date, expected));
    }
    std::panic::set_hook(Box::new(|_| {}));
    for residue in [0, 1] {
        assert!(
            std::panic::catch_unwind(|| subtract(
                &mut Stamp {
                    date: 0,
                    clock: sentinel
                },
                &input,
                i64::MIN,
                residue
            ))
            .is_err()
        );
    }
    println!(
        "{n} linear nanosecond comparisons, three extended fractions, two negation traps passed"
    );
}
