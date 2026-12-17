//! Queue retry after a failed send, with scripted sleep and socket operations.
use super::{FirstPoll, Step};
use crate::connect::{Handoff, Request};
use std::{task::Poll, time::Duration};

pub struct Delay<T> {
    attempt: FirstPoll,
    sleep: T,
}

pub enum Retry<T> {
    Pending(Delay<T>),
    Expired,
    Reconnecting(FirstPoll, Handoff),
}

impl<S> Step<S> {
    /// Supply the originating attempt. Preserve ownership on non-error paths.
    pub fn retry<T>(
        self,
        attempt: FirstPoll,
        arm: impl FnOnce(Duration) -> T,
    ) -> Result<Delay<T>, (Self, FirstPoll)> {
        match self {
            Self::Retry(_) => Ok(attempt.retry_delay(arm)),
            other => Err((other, attempt)),
        }
    }
}

impl FirstPoll {
    fn retry_delay<T>(self, arm: impl FnOnce(Duration) -> T) -> Delay<T> {
        Delay {
            attempt: self,
            sleep: arm(Duration::from_secs(2)),
        }
    }
}

impl<T: FnMut() -> Poll<()>> Delay<T> {
    /// Ready re-enters the socket path within the same poll. Dropping the
    /// scripted sleep represents release on completion or cancellation.
    pub fn poll(
        mut self,
        outer: impl FnOnce((i64, u32)) -> Poll<()>,
        reply: impl FnMut(Request) -> i32,
    ) -> Retry<T> {
        if (self.sleep)().is_ready() {
            drop(self.sleep);
            let handoff = self.attempt.handoff(reply);
            Retry::Reconnecting(self.attempt, handoff)
        } else if outer(self.attempt.deadline).is_ready() {
            Retry::Expired
        } else {
            Retry::Pending(self)
        }
    }
}

use super::super::completion::{greeting::Greeting, Completion};
use std::net::SocketAddrV4;

/// Logical input to error conversion. The fallback owns the copied message.
/// Its kind is the observed byte, independent of host ErrorKind numbering.
#[derive(Debug, PartialEq, Eq)]
pub enum ConnectError {
    Word(u64),
    Resolution { kind: u8, message: String },
}

pub enum Next<T> {
    Send(FirstPoll, Greeting),
    Wait(Delay<T>),
    Unhandled(FirstPoll, Completion),
}

impl FirstPoll {
    /// Continue a queue connect from this attempt on normal helper returns.
    /// The diagnostic borrows the converted error until reporting finishes.
    pub fn after_connect<E, T>(
        self,
        result: Completion,
        convert: impl FnOnce(ConnectError) -> E,
        report: impl FnOnce(SocketAddrV4, &E),
        arm: impl FnOnce(Duration) -> T,
    ) -> Next<T> {
        let input = match self.greeting(result) {
            Ok(greeting) => return Next::Send(self, greeting),
            Err(Completion::MissingError | Completion::Error(0)) => ConnectError::Resolution {
                kind: 20,
                message: "could not resolve to any address".to_owned(),
            },
            Err(Completion::Error(word)) => ConnectError::Word(word),
            Err(other) => return Next::Unhandled(self, other),
        };
        let error = convert(input);
        report(self.destination, &error);
        drop(error);
        Next::Wait(self.retry_delay(arm))
    }
}
