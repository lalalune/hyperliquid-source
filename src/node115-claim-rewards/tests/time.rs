use node115_claim_rewards::LedgerTime;
use std::fmt::{self, Write};

#[test]
fn fractions_and_leap() {
    for (nanos, suffix) in [
        (0, "59"),
        (1, "59.000000001"),
        (1000, "59.000001"),
        (1000000, "59.001"),
        (1000000000, "60"),
        (1999999999, "60.999999999"),
    ] {
        assert_eq!(
            LedgerTime {
                seconds: 86399,
                nanos
            }
            .to_string(),
            format!("23:59:{suffix}")
        );
    }
}
#[test]
fn stops_at_failed_write() {
    struct Limit(usize, String);
    impl Write for Limit {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            if s.len() > self.0 {
                return Err(fmt::Error);
            }
            self.0 -= s.len();
            self.1.push_str(s);
            Ok(())
        }
    }
    for n in 0..18 {
        let mut w = Limit(n, String::new());
        assert!(
            write!(
                w,
                "{}",
                LedgerTime {
                    seconds: 59,
                    nanos: 1
                }
            )
            .is_err()
        );
        assert!("00:00:59.000000001".starts_with(&w.1));
        assert!(w.1.len() >= n.min(8));
    }
    assert!(
        write!(
            String::new(),
            "{}",
            LedgerTime {
                seconds: 360000,
                nanos: 0
            }
        )
        .is_err()
    );
}

#[test]
fn shift_leap_and_day_boundaries() {
    let time = LedgerTime {
        seconds: 86399,
        nanos: 1_900_000_000,
    };
    for (s, n, expected) in [
        (0, 99_999_999, (86399, 1_999_999_999, 0)),
        (0, 100_000_000, (0, 0, 86400)),
        (-1, 0, (86399, 900_000_000, 0)),
        (-1, 1, (86399, 900_000_001, 0)),
        (86401, 0, (0, 900_000_000, 172800)),
    ] {
        let (t, carry) = time.shift(s, n);
        assert_eq!((t.seconds, t.nanos, carry), expected);
    }
    let start = LedgerTime {
        seconds: 0,
        nanos: 0,
    };
    let (t, carry) = start.shift(-1, 999_999_999);
    assert_eq!((t.seconds, t.nanos, carry), (86399, 999_999_999, -86400));
}
