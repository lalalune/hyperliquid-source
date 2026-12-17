//! Connected part of the #115 non-validator task at 0x5a82670.
use super::{
    BootstrapReply, ClientBatchError, MempoolTx, NvExecution, NvInput, NvInputError, NvReceiver,
    NvStreamError, NvStreamIo,
};
use crate::{NodeError, SharedStreamMsg, gossip_rpc::wire::Client};
use std::{
    future::poll_fn, net::Ipv4Addr, ops::ControlFlow, sync::Mutex, task::Poll, time::Duration,
};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum NvDisconnect {
    /// The delay has elapsed. Select a peer from a fresh configuration snapshot.
    Reconnect,
    /// The local execution receiver is gone. End the worker.
    ClientBlockSend,
}

/// Receiver-side effects in addition to the verified block queue.
/// In the replay worker both send methods use the same ReplaySender.
/// A rejected transaction still reaches the yield at 0x5a87d03.
pub trait NvForwardIo<E>: NvStreamIo {
    fn lagged(&mut self, peer: Ipv4Addr, dropped: u64);
    /// Optional hourly writer at 0x5a887cc. Call MempoolLog::record here
    /// when enabled. Its decode result never gates transaction forwarding.
    fn record_tx(&mut self, _tx: MempoolTx<'_>) {}
    fn send_tx(&mut self, tx: SharedStreamMsg) -> bool;
    /// Publish the disconnected state before waiting or releasing the
    /// receiver. None indicates that the reader finished and the queue drained.
    fn disconnected(&mut self, peer: Ipv4Addr, error: Option<&NvStreamError<E>>);
}

// Both yield sites (0x5a83cce and 0x5a87d39) arrange a wake and return
// Pending exactly once. There is no delay or polling of the next row here.
async fn yield_once() {
    let mut first = true;
    poll_fn(|cx| {
        if std::mem::take(&mut first) {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await
}

impl NvReceiver<'_> {
    /// Drain one greeting's channel, including all bootstrap pages, until
    /// disconnect. The query uses the live peer. Hardfork and span failures
    /// preserve the assertion/exit boundary instead of selecting a new peer.
    pub async fn forward<P, E, Timer: Future<Output = ()>>(
        mut self,
        peer: Ipv4Addr,
        execution: &Mutex<NvExecution<P>>,
        io: &mut impl NvForwardIo<E>,
        mut query: impl AsyncFnMut(Ipv4Addr, u64, u64, Duration) -> Result<BootstrapReply, NodeError>,
        mut verify: impl FnMut(&[Client], u64, &NvExecution<P>) -> Result<(), ClientBatchError<E>>,
        sleep: impl FnOnce(Duration) -> Timer,
    ) -> Result<NvDisconnect, NvInputError> {
        'receive: loop {
            let row = poll_fn(|cx| self.poll_payload(cx, |n| io.lagged(peer, n))).await;
            let Some(row) = row else {
                io.disconnected(peer, None);
                break;
            };
            if let NvInput::Block(mut replay) =
                self.session
                    .accept_with(row, io, NvForwardIo::record_tx, NvForwardIo::send_tx)?
            {
                loop {
                    let reply = match replay.request() {
                        Some((first, last, timeout)) => {
                            Some(query(peer, first, last, timeout).await)
                        }
                        None => None,
                    };
                    match replay.step(
                        |_, _, _| reply.expect("query phase"),
                        execution,
                        io,
                        &mut verify,
                    ) {
                        Ok(ControlFlow::Continue(next)) => {
                            replay = next;
                            // Only a delivered bootstrap row yields. Page
                            // exhaustion immediately starts the next query.
                            if replay.request().is_none() {
                                yield_once().await;
                            }
                        }
                        Ok(ControlFlow::Break(_)) => break,
                        Err(error) => {
                            io.disconnected(peer, Some(&error));
                            if matches!(
                                error,
                                NvStreamError::Node(NodeError::NvStreamClientBlockSend(_))
                            ) {
                                return Ok(NvDisconnect::ClientBlockSend);
                            }
                            break 'receive;
                        }
                    }
                }
            }
            yield_once().await;
        }
        // 0x5a850e2 drops the receiver *after* the timer. The producer
        // can still publish into this channel while the wait is pending.
        sleep(Self::RECONNECT_DELAY).await;
        drop(self);
        Ok(NvDisconnect::Reconnect)
    }
}
