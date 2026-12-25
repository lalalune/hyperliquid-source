#[path = "../../../src/node115-schedule-cancel/diagnostic.rs"]
mod diagnostic;
use node115_schedule_cancel::{Entry, Moment, Tracker, Volume, Volumes};

fn main() {
    let user = [3; 20];
    let mut volumes = Volumes::default();
    let now = Moment::from_unix_millis(0).unwrap();
    let mut tracker = Tracker::default();
    tracker.entries.insert(
        user,
        Entry {
            fired_count: 10,
            deadline: Moment::from_unix_millis(9000),
        },
    );
    let original = tracker.clone();
    for arg in std::env::args().skip(1) {
        let ms = arg.parse::<u64>().unwrap();
        for scaled in [99_999_999, 100_000_000] {
            volumes.spot.insert(user, Volume { scaled, raw: 0 });
            let (result, message) =
                diagnostic::request_with_diagnostic(&mut tracker, &volumes, user, Some(ms), now);
            assert_eq!(tracker, original);
            println!(
                "{ms} {scaled} {:#x} {}",
                result.native_tag(),
                message.as_deref().unwrap_or("-")
            );
        }
    }
}
