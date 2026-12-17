//! Timestamped FIFO forwarding in node #115, node/src/channel.rs.
use std::{future::Future, sync::Once, time::Duration};

use node115_base::{
    scheduled::{self, Task},
    time::NaiveDateTime,
};

/// The channel label and the optional task name are separate at launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduledChannel {
    ClientBlockOrTx,
    NodeStreamConnection,
    ExternalTx,
}

impl ScheduledChannel {
    pub fn label(self) -> &'static str {
        match self {
            Self::ClientBlockOrTx => "client block or tx",
            Self::NodeStreamConnection => "node_stream_connection",
            Self::ExternalTx => "external_tx_forwarder",
        }
    }

    /// Submit a forwarding future to the same optional-name scheduler as
    /// the builders at 0x2e06e40, 0x2e06ac0 and 0x5a7c7d0. Share the
    /// observer guard across named launches.
    pub fn launch<W: Future<Output = ()> + Send + 'static, Handle>(
        self,
        init: &Once,
        task: impl Future<Output = ()> + Send + 'static,
        timer: impl Fn(Duration) -> W + Copy + Send + 'static,
        named: impl Fn(&str, bool, Task) + Copy,
        spawn: impl FnOnce(Task) -> Handle,
    ) {
        let name =
            (self != Self::NodeStreamConnection).then(|| format!("{}_forwarder", self.label()));
        scheduled::launch_optional(init, name.as_deref(), Box::pin(task), timer, named, spawn);
    }
}

/// At 0x2e071c0, 0x2e075f0 and 0x5a71040 each receive owns the head
/// until its timer finishes. A failed send consumes the item and ends
/// the worker. The unbounded sender's ordinary completion tag is 5.
pub async fn forward_scheduled<T, W: Future<Output = ()>>(
    mut receive: impl AsyncFnMut() -> Option<(NaiveDateTime, T)>,
    mut send: impl FnMut(T) -> bool,
    mut now: impl FnMut() -> NaiveDateTime,
    mut timer: impl FnMut(Duration) -> W,
) {
    while let Some((due, item)) = receive().await {
        let sample = now();
        if due >= sample {
            // Crossing midnight from a leap second can give a negative
            // difference even when the packed calendar fields sort later.
            let delta = due.signed_duration_since(sample);
            let seconds = delta.num_seconds() as f64 + f64::from(delta.subsec_nanos()) / 1e9;
            scheduled::wait(seconds.max(0.0), &mut timer).await;
        }
        if !send(item) {
            break;
        }
    }
}
