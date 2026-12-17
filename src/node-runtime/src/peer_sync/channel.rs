//! The one producer and one receiver created at #115 0x5a861b3.
//! The producer can keep reading while the receiver bootstraps a gap.
//! A slow receiver loses the oldest unread messages and keeps its session.

use super::{
    NvInput, NvInputError, NvSession, NvStream, NvWireMessage,
    session::{MESSAGE_LIMIT, read_payload},
};
use crate::{SharedStreamMsg, gossip_rpc::wire::ReplayPayload};
use net_utils::{FramedTcpStream, TcpError};
use std::{
    collections::VecDeque,
    fmt,
    future::poll_fn,
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

// 0x59645b2 rounds the requested count to a power of two.
const CAPACITY: usize = 1_000usize.next_power_of_two();

struct Channel {
    unread: Option<VecDeque<ReplayPayload>>,
    dropped: u64,
    closed: bool,
    waiter: Option<Waker>,
}

/// Sending never waits for the receiver to free a slot. Drop the sender
/// when the reader finishes so the receiver can drain and reconnect.
pub struct NvSender(Arc<Mutex<Channel>>);

pub struct NvReceiver<'a> {
    channel: Arc<Mutex<Channel>>,
    pub(super) session: NvSession<'a>,
}

#[derive(Debug)]
pub enum NvReadError<E = TcpError> {
    Frame(E),
    Timeout,
    ReceiverClosed,
}

impl<E: fmt::Display> fmt::Display for NvReadError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(error) => error.fmt(f),
            Self::Timeout => f.write_str("lu::timeout nv_stream_msg: deadline has elapsed"),
            Self::ReceiverClosed => f.write_str("client block receiver closed"),
        }
    }
}

impl NvStream {
    /// Start a fresh channel after a successful live greeting.
    pub fn start_channel(&mut self, hardfork: [u64; 2]) -> (NvSender, NvReceiver<'_>) {
        let channel = Arc::new(Mutex::new(Channel {
            unread: Some(VecDeque::with_capacity(CAPACITY)),
            dropped: 0,
            closed: false,
            waiter: None,
        }));
        (
            NvSender(channel.clone()),
            NvReceiver {
                channel,
                session: self.start_session(hardfork),
            },
        )
    }
}

impl NvSender {
    /// 0x5a806f0 gives each live message a fresh deadline. Supply the typed
    /// transport read with header timing, description, limit and blocking
    /// decode mode, in that order. Both flags are false for this worker.
    pub async fn forward_timed<S, E, Timer: Future<Output = ()>>(
        self,
        mut peer: S,
        mut read: impl AsyncFnMut(&mut S, bool, &'static str, u64, bool) -> Result<NvWireMessage, E>,
        mut sleep: impl FnMut(Duration) -> Timer,
    ) -> Result<(), NvReadError<E>> {
        loop {
            let message = {
                let mut deadline = pin!(sleep(Duration::from_secs(20)));
                let mut frame = pin!(read(
                    &mut peer,
                    false,
                    "gossip stream msg",
                    MESSAGE_LIMIT,
                    false
                ));
                poll_fn(|cx| match frame.as_mut().poll(cx) {
                    Poll::Ready(result) => Poll::Ready(result.map_err(NvReadError::Frame)),
                    Poll::Pending => deadline
                        .as_mut()
                        .poll(cx)
                        .map(|()| Err(NvReadError::Timeout)),
                })
                .await?
            };
            // The timer is gone before publication. Receiver closure is
            // observed only after a complete read (0x5a80ede..0x5a80eeb).
            self.send(message.0)
                .map_err(|_| NvReadError::ReceiverClosed)?;
        }
    }

    /// Forward completed frames until a read fails or the receiver closes.
    /// The socket owner supplies the read deadline. Dropping the producer
    /// on return wakes a waiting consumer and leaves earlier rows available.
    pub fn forward(self, mut peer: FramedTcpStream) -> Result<(), NvReadError> {
        loop {
            self.send(read_payload(&mut peer).map_err(NvReadError::Frame)?)?;
        }
    }

    pub fn send(&self, payload: ReplayPayload) -> Result<(), NvReadError> {
        let wake = {
            let mut state = self.0.lock().unwrap();
            let Channel {
                unread, dropped, ..
            } = &mut *state;
            let queue = unread.as_mut().ok_or(NvReadError::ReceiverClosed)?;
            if queue.len() == CAPACITY {
                queue.pop_front();
                *dropped = dropped.wrapping_add(1);
            }
            queue.push_back(payload);
            state.waiter.take()
        };
        if let Some(waker) = wake {
            waker.wake();
        }
        Ok(())
    }
}

impl Drop for NvSender {
    fn drop(&mut self) {
        let wake = {
            let mut state = self.0.lock().unwrap();
            state.closed = true;
            state.waiter.take()
        };
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}

impl NvReceiver<'_> {
    /// 0x5a87a35 selects this delay once all buffered rows have drained.
    pub const RECONNECT_DELAY: Duration = Duration::from_millis(100);

    /// Report each skipped prefix before rechecking the oldest retained
    /// message. The lag callback, waker operations and transaction sink run
    /// outside the lock. Ready(None) means the caller can reconnect.
    pub fn poll_input(
        &mut self,
        cx: &mut Context<'_>,
        lagged: impl FnMut(u64),
        send_tx: impl FnOnce(SharedStreamMsg) -> bool,
    ) -> Poll<Option<Result<NvInput<'_>, NvInputError>>> {
        self.poll_payload(cx, lagged)
            .map(|ready| ready.map(|payload| self.session.accept(payload, send_tx)))
    }

    pub(super) fn poll_payload(
        &mut self,
        cx: &mut Context<'_>,
        mut lagged: impl FnMut(u64),
    ) -> Poll<Option<ReplayPayload>> {
        let mut registration = None;
        loop {
            let mut state = self.channel.lock().unwrap();
            let lost = std::mem::take(&mut state.dropped);
            if lost != 0 {
                drop(state);
                lagged(lost);
                continue;
            }
            if let Some(message) = state.unread.as_mut().unwrap().pop_front() {
                return Poll::Ready(Some(message));
            }
            if state.closed {
                return Poll::Ready(None);
            }
            if state
                .waiter
                .as_ref()
                .is_some_and(|w| w.will_wake(cx.waker()))
            {
                return Poll::Pending;
            }
            if let Some(waker) = registration {
                let old = state.waiter.replace(waker);
                drop(state);
                drop(old);
                return Poll::Pending;
            }
            // A send or closure can race the clone. Recheck under the
            // same mutex before installing a new pending registration.
            drop(state);
            registration = Some(cx.waker().clone());
        }
    }
}

impl Drop for NvReceiver<'_> {
    fn drop(&mut self) {
        let mut state = self.channel.lock().unwrap();
        let unread = state.unread.take();
        let waiter = state.waiter.take();
        drop(state);
        drop(waiter);
        drop(unread);
    }
}
