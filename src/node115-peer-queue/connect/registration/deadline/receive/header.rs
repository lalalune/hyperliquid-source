//! Timed queue header at 0x2b78ec4. The caller fixes +0x2d1 to one.
//! Clock readings are normalized. The arm callback handles the fallback
//! for a deadline beyond the signed seconds range.
use super::{FirstPoll, Receive, Socket, Stream};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

pub type InstantParts = (i64, u32);

pub struct Header<D, T, P, R: FnOnce(Socket)> {
    driver: D,
    timer: T,
    prefix: P,
    stream: Stream<R>,
    outer: InstantParts,
    started: InstantParts,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure<E> {
    Read(E),
    Timeout,
    TooLong(u32),
}

pub enum Outcome<H, E> {
    Pending(H),
    Expired,
    Failed(Socket, Failure<E>),
    Body {
        receive: Receive,
        length: u32,
        transform: bool,
    },
}

impl Receive {
    /// Start after a successful send. Pass the originating attempt and a
    /// prefix poller which keeps its partial input between calls.
    pub fn start_header<D, T, P, R: FnOnce(Socket), E>(
        self,
        attempt: &FirstPoll,
        now: impl FnMut() -> InstantParts,
        arm: impl FnOnce(Option<InstantParts>) -> (D, T),
        prefix: P,
        release: R,
    ) -> Header<D, T, P, R>
    where
        P: FnMut(&Socket) -> Poll<Result<(u32, u8), E>>,
        T: FnMut() -> Poll<()>,
    {
        self.arm_header(attempt, now, arm, prefix, release)
    }

    /// Drive a stream's read_header future and timer with the task waker.
    /// Use a pinned handle for a future that cannot move after polling.
    pub fn start_async_header<D, T, P, R: FnOnce(Socket), E>(
        self,
        attempt: &FirstPoll,
        now: impl FnMut() -> InstantParts,
        arm: impl FnOnce(Option<InstantParts>) -> (D, T),
        prefix: P,
        release: R,
    ) -> Header<D, T, P, R>
    where
        P: Future<Output = Result<(u32, u8), E>> + Unpin,
        T: Future<Output = ()> + Unpin,
    {
        self.arm_header(attempt, now, arm, prefix, release)
    }

    fn arm_header<D, T, P, R: FnOnce(Socket)>(
        self,
        attempt: &FirstPoll,
        mut now: impl FnMut() -> InstantParts,
        arm: impl FnOnce(Option<InstantParts>) -> (D, T),
        prefix: P,
        release: R,
    ) -> Header<D, T, P, R> {
        let started = now();
        let (seconds, nanos) = now();
        let (driver, timer) = arm(seconds.checked_add(40).map(|s| (s, nanos)));
        Header {
            driver,
            timer,
            prefix,
            stream: Stream(Some((self, release))),
            outer: attempt.deadline,
            started,
        }
    }
}

impl<D, T, P, R: FnOnce(Socket)> Header<D, T, P, R> {
    /// Timer polling includes scheduler admission. Observe elapsed time
    /// only on a ready prefix (including an error), after timer teardown.
    pub fn poll<E>(
        self,
        outer: impl FnOnce(InstantParts) -> Poll<()>,
        elapsed: impl FnOnce(InstantParts),
    ) -> Outcome<Self, E>
    where
        P: FnMut(&Socket) -> Poll<Result<(u32, u8), E>>,
        T: FnMut() -> Poll<()>,
    {
        self.advance(
            &mut (),
            |p, s, _| p(s),
            |t, _| t(),
            |at, _| outer(at),
            elapsed,
        )
    }

    /// Resume both futures in the current task. Poll the outer deadline
    /// with that same context only if both inner futures suspended.
    pub fn poll_async<E>(
        self,
        cx: &mut Context<'_>,
        outer: impl FnOnce(InstantParts, &mut Context<'_>) -> Poll<()>,
        elapsed: impl FnOnce(InstantParts),
    ) -> Outcome<Self, E>
    where
        P: Future<Output = Result<(u32, u8), E>> + Unpin,
        T: Future<Output = ()> + Unpin,
    {
        self.advance(
            cx,
            |p, _, cx| Pin::new(p).poll(cx),
            |t, cx| Pin::new(t).poll(cx),
            outer,
            elapsed,
        )
    }

    fn advance<C, E>(
        mut self,
        cx: &mut C,
        prefix: impl FnOnce(&mut P, &Socket, &mut C) -> Poll<Result<(u32, u8), E>>,
        timer: impl FnOnce(&mut T, &mut C) -> Poll<()>,
        outer: impl FnOnce(InstantParts, &mut C) -> Poll<()>,
        elapsed: impl FnOnce(InstantParts),
    ) -> Outcome<Self, E> {
        let socket = &self.stream.0.as_ref().expect("live stream").0.socket;
        let result = match prefix(&mut self.prefix, socket, cx) {
            Poll::Ready(value) => value.map_err(Failure::Read),
            Poll::Pending if timer(&mut self.timer, cx).is_ready() => Err(Failure::Timeout),
            Poll::Pending if outer(self.outer, cx).is_ready() => return Outcome::Expired,
            Poll::Pending => return Outcome::Pending(self),
        };
        drop(self.driver);
        drop(self.timer);
        if !matches!(result, Err(Failure::Timeout)) {
            elapsed(self.started);
        }
        let (receive, _) = self.stream.0.take().expect("live stream");
        match result {
            Ok((length, marker)) if receive.admits(length) => Outcome::Body {
                receive,
                length,
                transform: marker == 1,
            },
            Ok((length, _)) => Outcome::Failed(receive.socket, Failure::TooLong(length)),
            Err(error) => Outcome::Failed(receive.socket, error),
        }
    }
}
