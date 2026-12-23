#[path = "../diagnostic.rs"]
mod diagnostic;

use diagnostic::request_with_diagnostic;
use node115_schedule_cancel::{Moment, Outcome, Tracker, Volume, Volumes};

#[test]
fn range_error_keeps_the_unsigned_input_only_after_admission() {
    let user = [7; 20];
    let now = Moment::from_unix_millis(0).unwrap();
    let mut tracker = Tracker::default();
    let mut volumes = Volumes::default();
    assert_eq!(
        request_with_diagnostic(&mut tracker, &volumes, user, Some(u64::MAX), now),
        (Outcome::InsufficientVolume { reported: 0.0 }, None)
    );
    volumes.spot.insert(
        user,
        Volume {
            scaled: 100_000_000,
            raw: 0,
        },
    );
    for (millis, message) in [
        (
            8_210_266_876_800_000,
            "from_unix_millis: out-of-range input 8210266876800000",
        ),
        (
            u64::MAX,
            "from_unix_millis: out-of-range input 18446744073709551615",
        ),
    ] {
        let (outcome, diagnostic) =
            request_with_diagnostic(&mut tracker, &volumes, user, Some(millis), now);
        assert_eq!(outcome.native_tag(), 0x89);
        assert_eq!(diagnostic.as_deref(), Some(message));
        assert!(tracker.entries.is_empty());
    }
    for deadline in [Some(8_210_266_876_799_999), None] {
        assert_eq!(
            request_with_diagnostic(&mut tracker, &volumes, user, deadline, now),
            (Outcome::Accepted, None)
        );
        assert_eq!(
            tracker.entries[&user].deadline,
            deadline.and_then(Moment::from_unix_millis)
        );
    }
}
