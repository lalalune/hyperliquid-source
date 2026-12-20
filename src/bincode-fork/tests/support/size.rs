//! Check termination without losing access to the counter after the call.
use bincode_fork::EncodeError;

#[track_caller]
pub fn check(outcome: &str, write: impl FnOnce() -> Result<(), EncodeError>) {
    match outcome {
        "ok" => assert_eq!(write(), Ok(())),
        #[cfg(not(feature = "node115-writers"))]
        "overflow" => assert_eq!(write(), Err(EncodeError::Other("size overflow"))),
        #[cfg(feature = "node115-writers")]
        "overflow" => {
            // Only inspect the committed prefix after unwinding. Never resume encoding.
            let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(write))
                .expect_err("the #115 counter returned from a failed addition");
            assert_eq!(
                payload.downcast_ref::<&str>().copied(),
                Some("attempt to add with overflow")
            );
        }
        other => panic!("unknown counter outcome {other}"),
    }
}
