//! Shell wait and output retry policy at node #115 addresses 0x1561970 and 0x1561bb0.
use crate::cadence::duration_from_seconds;
use anyhow::Result;

/// Run immediately, then retry once after each delay in seconds.
/// An empty slice disables retries. Only an absent slice selects the defaults.
///
/// # Errors
/// On exhaustion, include the selected delays and the final error in the message.
pub fn sleep_retry<T>(
    mut attempt: impl FnMut() -> Result<T>,
    name: &str,
    sleep_times: Option<&[f64]>,
) -> Result<T> {
    let mut last_err = match attempt() {
        Ok(value) => return Ok(value),
        Err(err) => err,
    };
    let sleep_times = sleep_times.unwrap_or(&[0.001, 0.05, 1.0]);
    for &seconds in sleep_times {
        std::thread::sleep(duration_from_seconds(seconds));
        match attempt() {
            Ok(value) => return Ok(value),
            Err(err) => last_err = err,
        }
    }
    Err(anyhow::Error::msg(format!(
        "sleep_retry retried {name} for sleep times {sleep_times:?} last err {last_err}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn success_does_not_consume_remaining_delays() {
        for succeed_at in 1..=3 {
            let mut calls = 0;
            sleep_retry(
                || {
                    calls += 1;
                    assert!(calls <= succeed_at);
                    anyhow::ensure!(calls == succeed_at, "busy");
                    Ok(())
                },
                "shell::wait_retry",
                Some(&[0.0, 0.0]),
            )
            .unwrap();
            assert_eq!(calls, succeed_at);
        }
    }

    #[test]
    fn explicit_empty_schedule_runs_once_and_preserves_display() {
        let mut calls = 0;
        let error = sleep_retry::<()>(
            || {
                calls += 1;
                Err(anyhow::anyhow!("inner").context("outer"))
            },
            "wait",
            Some(&[]),
        )
        .unwrap_err();
        assert_eq!(calls, 1);
        assert_eq!(
            error.to_string(),
            "sleep_retry retried wait for sleep times [] last err outer"
        );
    }

    #[test]
    fn failed_attempt_replaces_previous_error_after_call() {
        let first = Arc::new("busy");
        let mut calls = 0;
        let error = sleep_retry::<()>(
            || {
                calls += 1;
                assert_eq!(Arc::strong_count(&first), if calls == 2 { 2 } else { 1 });
                match calls {
                    1 => Err(anyhow::Error::msg(Arc::clone(&first))),
                    2 => anyhow::bail!("later"),
                    3 => anyhow::bail!("final"),
                    _ => unreachable!(),
                }
            },
            "test",
            Some(&[-1.0, f64::NAN]),
        )
        .unwrap_err();
        assert_eq!(calls, 3);
        assert_eq!(
            error.to_string(),
            "sleep_retry retried test for sleep times [-1.0, NaN] last err final"
        );
    }

    #[test]
    fn default_waits_allow_three_retries() {
        let mut calls = 0;
        let error = sleep_retry::<()>(
            || {
                calls += 1;
                anyhow::bail!("failure {calls}")
            },
            "shell::wait_retry",
            None,
        )
        .unwrap_err();
        assert_eq!(calls, 4);
        assert_eq!(
            error.to_string(),
            "sleep_retry retried shell::wait_retry for sleep times [0.001, 0.05, 1.0] last err failure 4"
        );
    }
}
