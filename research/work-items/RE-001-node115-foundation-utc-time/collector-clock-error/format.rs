//! The fixture constructs times from constants without sampling a live clock.
use std::time::{Duration, UNIX_EPOCH};

#[test]
fn epoch_error() {
    for (delta, text) in [
        (Duration::from_nanos(1), "1ns"),
        (Duration::from_millis(123), "123ms"),
        (Duration::new(3, 1), "3.000000001s"),
    ] {
        let early = UNIX_EPOCH.checked_sub(delta).unwrap();
        let failure = early.duration_since(UNIX_EPOCH).unwrap_err();
        assert_eq!(failure.duration(), delta);
        assert_eq!(format!("{failure:?}"), format!("SystemTimeError({text})"));
        assert_eq!(
            format!("{failure:#?}"),
            format!("SystemTimeError(\n    {text},\n)")
        );
    }
}
