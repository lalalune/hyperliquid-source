//! The alert retry loop in node #115 at 0x158cdc0 and 0x15a6680.
//! The caller supplies the request future and handles any terminal error.

use anyhow::Result;
use std::future::Future;
use std::time::Duration;

/// Try once immediately, then wait 1, 2, 4 and 8 seconds between failures.
/// Dropping the returned future cancels the current wait or request.
///
/// # Errors
/// After the fifth failure, report the schedule and the final error.
pub fn retry_alert<F>(attempt: impl FnMut() -> F) -> impl Future<Output = Result<()>>
where
    F: Future<Output = Result<()>>,
{
    retry("slack alert", attempt, vec![1.0, 2.0, 4.0, 8.0])
}

async fn retry<F: Future<Output = Result<()>>>(
    name: &str,
    mut attempt: impl FnMut() -> F,
    delays: Vec<f64>,
) -> Result<()> {
    let mut last = match attempt().await {
        Ok(()) => return Ok(()),
        Err(error) => error,
    };
    for &seconds in &delays {
        wait(seconds).await;
        match attempt().await {
            Ok(()) => return Ok(()),
            Err(error) => last = error,
        }
        // The suspended retry keeps the delay at +0x98.
        let _elapsed = seconds;
    }
    // At 0x44c67f the byte 0x0a is the length of " last err ".
    Err(anyhow::anyhow!(
        "async_sleep_retry retried {name} for sleep times {delays:?} last err {last}"
    ))
}

async fn wait(seconds: f64) {
    if seconds != 0.0 {
        sleep(seconds).await;
    }
    // Both copies retain the input while the inner timer is pending.
    let _elapsed = seconds;
}

async fn sleep(seconds: f64) {
    tokio::time::sleep(Duration::from_secs_f64(seconds)).await;
}
