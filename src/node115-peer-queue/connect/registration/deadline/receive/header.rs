//! Timed queue header at 0x2b78ec4. The caller fixes +0x2d1 to one.
//! Clock readings are normalized. The arm callback handles the fallback
//! for a deadline beyond the signed seconds range.
use super::{FirstPoll, Receive, Socket, Stream};
use std::task::Poll;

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
        mut now: impl FnMut() -> InstantParts,
        arm: impl FnOnce(Option<InstantParts>) -> (D, T),
        prefix: P,
        release: R,
    ) -> Header<D, T, P, R>
    where
        P: FnMut(&Socket) -> Poll<Result<(u32, u8), E>>,
        T: FnMut() -> Poll<()>,
    {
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
        mut self,
        outer: impl FnOnce(InstantParts) -> Poll<()>,
        elapsed: impl FnOnce(InstantParts),
    ) -> Outcome<Self, E>
    where
        P: FnMut(&Socket) -> Poll<Result<(u32, u8), E>>,
        T: FnMut() -> Poll<()>,
    {
        let socket = &self.stream.0.as_ref().expect("live stream").0.socket;
        let result = match (self.prefix)(socket) {
            Poll::Ready(value) => value.map_err(Failure::Read),
            Poll::Pending if (self.timer)().is_ready() => Err(Failure::Timeout),
            Poll::Pending if outer(self.outer).is_ready() => return Outcome::Expired,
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
