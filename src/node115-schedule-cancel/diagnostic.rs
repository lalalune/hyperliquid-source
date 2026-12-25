//! Schedule-cancel admission with the #115 timestamp error message.
//! Callers needing only the tag can use the original request directly.
use node115_schedule_cancel::{Address, Moment, Outcome, Tracker, Volumes, request};

/// Keep the diagnostic tied to the exact input that produced tag 0x89.
/// Admission (including the volume gate) and mutations happen exactly once.
pub fn request_with_diagnostic(
    tracker: &mut Tracker,
    volumes: &Volumes,
    user: Address,
    deadline_ms: Option<u64>,
    now: Moment,
) -> (Outcome, Option<String>) {
    let outcome = request(tracker, volumes, user, deadline_ms, now);
    let message = match (outcome, deadline_ms) {
        // Even the longest unsigned decimal fits the native bounded writer.
        (Outcome::TimestampOutOfRange, Some(ms)) => {
            Some(format!("from_unix_millis: out-of-range input {ms}"))
        }
        _ => None,
    };
    (outcome, message)
}
