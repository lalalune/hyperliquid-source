//! Established peer stream send loop at #115 0x2ad019d and 0x2ad41c5.

use super::{asynchronous::Stream, listener::sleep_seconds};
use crate::channel::Receiver;
use anyhow::Result;
use futures_util::{StreamExt, stream::unfold};
use std::{sync::Arc, time::Duration};
use tokio::io::AsyncWrite;

/// The two fields passed on to connection teardown after either branch fails.
#[derive(Debug)]
pub struct Disconnect {
    pub successful_checks: u64,
    pub reason: String,
}

/// Run the send side of an established connection. The caller supplies the
/// peer check (0x2ae0920) and the first-success notification (0x4fac470).
/// The byte at +0x11c8 is kept raw. Value 4 bypasses the check.
///
/// The caller at 0x2ad03b2 uses the explicit 60-second chunk deadline.
/// The one at 0x2ad43da selects the frame writer's default (20 seconds).
pub async fn run<const EXPLICIT_TIMEOUT: bool>(
    mut stream: Stream<impl AsyncWrite + Unpin>,
    mut frames: Receiver<Arc<Vec<u8>>>,
    peer_kind: u8,
    mut verify: impl AsyncFnMut() -> Result<()>,
    mut on_first_success: impl FnMut(),
) -> Disconnect {
    // Keep the in-flight sleep in the stream across message wins. A new
    // ten-second delay begins only when the next tick is first polled.
    let mut ticks = Box::pin(unfold((), |()| async {
        sleep_seconds(10.0).await;
        Some(((), ()))
    }));
    let mut successful_checks = 0_u64;
    let reason = loop {
        tokio::select! {
            Some(payload) = frames.recv() => {
                let wait = EXPLICIT_TIMEOUT.then_some(Duration::from_secs(60));
                if let Err(error) = stream.write_frame(&payload, wait).await {
                    break error.to_string();
                }
            }
            Some(()) = ticks.next() => {
                if peer_kind == 4 {
                    continue;
                }
                if let Err(error) = verify().await {
                    break format!("peer verification failed: {error}");
                }
                if successful_checks == 0 {
                    on_first_success();
                }
                successful_checks = successful_checks.saturating_add(1);
            }
        }
    };
    Disconnect {
        successful_checks,
        reason,
    }
}

#[cfg(test)]
mod tests;
