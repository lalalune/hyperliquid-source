//! The two base/src/lu.rs wrappers preserve an inner operation error
//! separately from expiry until the outer client or chunk writer handles the result.

use anyhow::{Result, anyhow};
use node115_base::cadence::duration_from_seconds;
use std::time::{Duration, Instant};
use tokio::time::timeout;

// At 0x5ab2841 the byte beside the inner state is zero (lu.rs:24).
#[cfg(any(feature = "tcp-client", test))]
pub(super) async fn connect<T>(
    operation: impl Future<Output = T>,
    seconds: f64,
    label: &str,
) -> Result<T> {
    // Binding the future first builds it in place: 0x5ab2680 copies the
    // 0x270-byte image once into its state (frame 0x8f8), not twice.
    let measured = measure_connect(operation, seconds, label, false);
    Ok(measured.await?.0)
}

// The write at 0x5ab3174 and the read at 0x59f829b set it to one
// (lu.rs:16). 0x5ab63c1 does the same for each wire chunk. All use
// the common inner deadline at lu.rs:33.
pub(super) async fn transfer<T>(
    operation: impl Future<Output = T>,
    seconds: f64,
    label: &str,
) -> Result<T> {
    Ok(measure(operation, seconds, label, true).await?.0)
}

// Projection of the retained fields and final monotonic sample. The
// consumers here discard the measurement. No effect of the mode byte
// on the timeout or its error message has been established.
#[derive(Debug, PartialEq)]
struct Measurement {
    elapsed: Duration,
    seconds: f64,
    transfer: bool,
}

fn since(start: Instant) -> Duration {
    start.elapsed()
}

async fn measure_connect<T>(
    operation: impl Future<Output = T>,
    seconds: f64,
    label: &str,
    transfer: bool,
) -> Result<(T, Measurement)> {
    let limit = duration_from_seconds(seconds);
    let start = Instant::now();
    // The timer and operation are dropped before error formatting or
    // the second clock read (0x5ab2afd and 0x5ab3670).
    let output = timeout(limit, operation)
        .await
        .map_err(|error| anyhow!("lu::timeout {label}: {error}"))?;
    let measurement = Measurement {
        elapsed: since(start),
        seconds,
        transfer,
    };
    Ok((output, measurement))
}

async fn measure<T>(
    operation: impl Future<Output = T>,
    seconds: f64,
    label: &str,
    transfer: bool,
) -> Result<(T, Measurement)> {
    let start = Instant::now();
    // The timer and operation are dropped before error formatting or
    // the second clock read (0x5ab2afd and 0x5ab3670).
    let output = timeout(duration_from_seconds(seconds), operation)
        .await
        .map_err(|error| anyhow!("lu::timeout {label}: {error}"))?;
    let measurement = Measurement {
        elapsed: since(start),
        seconds,
        transfer,
    };
    Ok((output, measurement))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        future::{pending, ready},
        pin::pin,
        task::{Context, Waker},
    };

    fn run(future: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn completion_wins_even_if_the_deadline_has_passed() {
        run(async {
            for mode in [false, true] {
                let (value, sample) = measure(ready(8), 0., "instant", mode).await.unwrap();
                assert_eq!(value, 8);
                assert_eq!(sample.transfer, mode);
                assert_eq!(sample.seconds, 0.);
            }
            let (result, sample) = measure(ready(Err::<(), _>("inner")), 2., "dial", false)
                .await
                .unwrap();
            assert_eq!(result, Err("inner"));
            assert_eq!(sample.seconds, 2.);
            assert!(!sample.transfer);
        });
    }

    struct Guard<'a>(&'a Cell<u32>);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    async fn stalled(_guard: Guard<'_>) -> Result<()> {
        pending().await
    }

    #[test]
    fn both_wrappers_release_on_expiry_and_preserve_inner_errors() {
        run(async {
            let drops = Cell::new(0);
            let err = connect(stalled(Guard(&drops)), 2., "dial")
                .await
                .unwrap_err();
            assert_eq!(err.to_string(), "lu::timeout dial: deadline has elapsed");
            assert_eq!(drops.get(), 1);
            let err = transfer(stalled(Guard(&drops)), 6., "read")
                .await
                .unwrap_err();
            assert_eq!(err.to_string(), "lu::timeout read: deadline has elapsed");
            assert_eq!(drops.get(), 2);
            let inner = || ready(Err::<(), _>(anyhow!("stream error")));
            assert_eq!(
                connect(inner(), 2., "dial").await.unwrap_err().to_string(),
                "stream error"
            );
            assert_eq!(
                transfer(inner(), 6., "read").await.unwrap_err().to_string(),
                "stream error"
            );
        });
    }

    #[test]
    fn cancel_before_and_after_timer_registration_drops_once() {
        run(async {
            let drops = Cell::new(0);
            drop(connect(stalled(Guard(&drops)), 2., "dial"));
            assert_eq!(drops.get(), 1);
            {
                let mut fut = pin!(connect(stalled(Guard(&drops)), 2., "dial"));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(fut.as_mut().poll(&mut cx).is_pending());
                tokio::time::advance(Duration::from_secs(1)).await;
                assert!(fut.as_mut().poll(&mut cx).is_pending());
                assert_eq!(drops.get(), 1);
            }
            assert_eq!(drops.get(), 2);
            tokio::time::advance(Duration::from_secs(2)).await;
            assert_eq!(drops.get(), 2);
        });
    }
}
