//! Offline consensus listener. All input and policy outcomes are synthetic.
#![forbid(unsafe_code)]
mod dispatch;
use messages::{Outbound, Task};
use net_utils::{
    channel::Sender,
    tcp::{
        admission::{PeerCounts, PeerKey},
        asynchronous::Stream,
        connection::{self, Next},
    },
};
use node115_listener_prefix::decode_prefix;
use std::{
    collections::VecDeque,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, ReadBuf};

const _: () = {
    assert!(size_of::<Task>() == 64);
    assert!(size_of::<Outbound>() == 400);
};

#[derive(Default)]
pub struct Trace {
    consumed: usize,
    frames: usize,
    releases: usize,
    closed: bool,
    alerts: usize,
    queued: usize,
    limited: usize,
    failure: Option<u8>,
}
pub type Record = Arc<Mutex<Trace>>;
pub struct Input {
    bytes: Vec<u8>,
    trace: Record,
    step: usize,
    paused: bool,
    stall: bool,
}
impl AsyncRead for Input {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.paused = !self.paused;
        if self.paused {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let mut record = self.trace.lock().unwrap();
        let i = record.consumed;
        if i == self.bytes.len() && self.stall {
            return Poll::Pending;
        }
        let n = (self.bytes.len() - i).min(self.step).min(buf.remaining());
        buf.put_slice(&self.bytes[i..i + n]);
        record.consumed += n;
        Poll::Ready(Ok(()))
    }
}
impl Drop for Input {
    fn drop(&mut self) {
        self.trace.lock().unwrap().closed = true;
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Outcome {
    RejectedAddress,
    Limited,
    InvalidBody,
    IdentityMismatch,
    Deliver,
}

fn consume(
    bytes: Vec<u8>,
    outcomes: &mut VecDeque<Outcome>,
    trace: &Record,
    sender: &Sender<Task>,
) -> Next {
    let mut log = trace.lock().unwrap();
    log.frames += 1;
    let Ok(prefix) = decode_prefix(bytes) else {
        log.failure = Some(0x21);
        return Next::Close;
    };
    if dispatch::body_decoder(&prefix).is_err() {
        log.failure = Some(0x21);
        return Next::Close;
    }
    match outcomes.pop_front().expect("missing fixture decision") {
        Outcome::Limited => {
            log.limited += 1;
            Next::Continue
        }
        Outcome::Deliver => {
            let event = Task::Send(Box::new(Outbound::Bytes(Arc::new(prefix.frame))));
            log.queued += usize::from(sender.send(event));
            Next::Continue
        }
        rejected => {
            log.failure = Some(match rejected {
                Outcome::RejectedAddress => 0x22,
                Outcome::InvalidBody => 0x25,
                Outcome::IdentityMismatch => 0x26,
                _ => unreachable!(),
            });
            Next::Close
        }
    }
}

pub fn start(
    stream: Stream<Input>,
    key: PeerKey,
    counts: PeerCounts,
    sender: Sender<Task>,
    mut decisions: VecDeque<Outcome>,
    trace: Record,
) -> Pin<Box<dyn Future<Output = ()>>> {
    let read = trace.clone();
    let frames = trace.clone();
    Box::pin(connection::serve(
        stream,
        key.ip,
        key.listener_port,
        false,
        move |_| read.lock().unwrap().alerts += 1,
        move |frame| consume(frame, &mut decisions, &frames, &sender),
        move |ip, listener_port| {
            let mut r = trace.lock().unwrap();
            assert!(!r.closed);
            counts.release(PeerKey { ip, listener_port });
            r.releases += 1;
        },
    ))
}

#[cfg(test)]
mod cases;
