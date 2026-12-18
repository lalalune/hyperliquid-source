// The #115 NodePort::listen specialization (0x2a64130, 0x2b905a0
// and the inlined path at 0x5a5e417). Binding precedes the accept loop.

use anyhow::{Error, Result};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;

/// Bind the supplied socket address with the observed two-second retry.
/// Dropping the future cancels a pending bind or delay.
pub async fn listen(address: SocketAddr) -> TcpListener {
    super::incoming::Listener::bind(address).await.into_inner()
}

pub(super) struct AsyncSleepRetry<B> {
    operation: B,
    description: &'static str,
    seconds: f64,
}

impl<B, F, T> AsyncSleepRetry<B>
where
    B: Fn() -> F,
    F: Future<Output = Result<T>>,
{
    pub(super) fn bind(operation: B) -> Self {
        // 0x2a64194, 0x2b90604 and 0x5a5e409 all force the same
        // LazyLock before building the retry descriptor.
        let _ = node115_base::build_mode::cached_arguments();
        Self {
            operation,
            description: "NodePort::listen",
            seconds: 2.0,
        }
    }

    pub(super) async fn forever(&self) -> T {
        self.retry(usize::MAX, sleep_seconds, |_| {}).await.unwrap()
    }

    async fn retry<D: Future<Output = ()>>(
        &self,
        attempts: usize,
        mut delay: impl FnMut(f64) -> D,
        mut observe: impl FnMut(&str),
    ) -> Result<T> {
        let mut last = None;
        for index in 0..attempts.max(1) {
            match (self.operation)().await {
                Ok(listener) => return Ok(listener),
                Err(error) => {
                    let message = format!(
                        "AsyncSleepRetry::retry desc=[{}] n_tries={index} failed: {error}",
                        self.description
                    );
                    // The test observer borrows the diagnostic before the move
                    // from +0xd8 into +0x78. The bind path retains it privately.
                    observe(&message);
                    last = Some(message);
                    // The error stays live through the delay, including the
                    // final attempt. Cancellation drops the timer first.
                    delay(self.seconds).await;
                }
            }
        }
        // 0x2a6430d..0x2a643cb and 0x2b9077d..0x2b9083b pass both values
        // through the adapters at 0x2600610 and 0x2600090. Each stops at
        // 10,000 bytes and then adds "[...]".
        {
            use node115_base::limited_display::LimitedDisplay;
            let reason = last.unwrap_or_default();
            let message = format!(
                "{} @@ [n_retries: {:?}]",
                LimitedDisplay(format_args!(
                    "async_sleep_retry retries exhausted: {reason}"
                )),
                LimitedDisplay(attempts)
            );
            drop(reason);
            Err(Error::msg(message))
        }
    }
}

// The outer future at 0x5a2f550 saves the duration at +8. The inner
// one at +0x10 receives the nonzero value and has its own resume tag.
pub(crate) async fn sleep_seconds(seconds: f64) {
    match &seconds {
        0.0 => (),
        delay => wait(*delay).await,
    }
}

// Its LSDA at 0x5a2f760 gives the f64 conversion panic (+0x2b1) and the
// Sleep constructor (+0x184) separate landing pads. A generic argument
// converted in place reproduces them. A plain f64 argument shares one.
async fn wait<D: Into<f64>>(seconds: D) {
    tokio::time::sleep(Duration::from_secs_f64(seconds.into())).await;
}

#[cfg(test)]
#[path = "listener/tests.rs"]
mod tests;
