use clock_shift::shift_clock;

fn main() {
    let mut count = 0;
    // Every ordinary second, both sides of the leap boundary, shift used by the callers.
    for s in 0..86400 {
        for n in [0, 999999999, 1000000000, 1999999999] {
            let (clock, days) = shift_clock(&[s, n], 600, 0);
            assert_eq!(clock, [(s + 600) % 86400, n % 1000000000]);
            assert_eq!(days, if s >= 85800 { 86400 } else { 0 });
            count += 1;
        }
    }
    println!("{count} ten-minute transitions");
    // Independently sum ordinary times in wide nanoseconds.
    let mut cases = 0;
    for s in [0, 1, 59, 86399] {
        for n in [0, 1, 500000000, 999999999] {
            for d in [-86401, -86400, -1, 0, 1, 86399, 86400, 86401] {
                for r in [0, 1, 500000000, 999999999] {
                    let total = (s as i128 + d as i128) * 1000000000 + n as i128 + r as i128;
                    let sec = total.div_euclid(1000000000);
                    let time = sec.rem_euclid(86400);
                    assert_eq!(
                        shift_clock(&[s, n], d, r),
                        (
                            [time as u32, total.rem_euclid(1000000000) as u32],
                            (sec - time) as i64
                        )
                    );
                    cases += 1;
                }
            }
        }
    }
    println!("{cases} wide sums");
    for (d, r, t, n, carry) in [
        (-2, 0, 86398, 500000000, 0),
        (-1, 0, 86399, 500000000, 0),
        (-1, 1, 86399, 500000001, 0),
        (0, 499999999, 86399, 1999999999, 0),
        (0, 500000000, 0, 0, 86400),
        (1, 0, 0, 500000000, 86400),
    ] {
        assert_eq!(shift_clock(&[86399, 1500000000], d, r), ([t, n], carry));
    }
    std::panic::set_hook(Box::new(|_| {}));
    for (s, n, d, r) in [
        (1, 0, i64::MAX, 0),
        (0, 999999999, i64::MAX, 1),
        (0, 0, i64::MIN, 0),
        (0, 2147483648, 0, 1_i32.wrapping_neg()),
    ] {
        assert!(std::panic::catch_unwind(|| shift_clock(&[s, n], d, r)).is_err());
    }
    println!("6 leap boundaries, 4 checked overflow cases passed");
}
