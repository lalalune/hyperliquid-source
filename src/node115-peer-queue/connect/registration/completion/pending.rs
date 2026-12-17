//! Outer timer arbitration for the queue's single registered address.
use super::{Completion, Effect, FirstPoll, Pending, Readiness, Socket};
use std::task::Poll;

pub struct Connecting {
    attempt: FirstPoll,
    saved: Pending,
}

pub enum ConnectStep {
    Pending(Connecting),
    Expired,
    Finished(FirstPoll, Completion),
}

impl FirstPoll {
    /// Supply readiness from this attempt. Only suspension polls the deadline.
    pub fn poll_connect(
        self,
        readiness: Readiness,
        outer: impl FnOnce((i64, u32)) -> Poll<()>,
        mut reply: impl FnMut(Effect<'_>) -> i32,
    ) -> ConnectStep {
        match self.complete(readiness, &mut reply) {
            Completion::Pending(saved) => {
                let deadline = self.deadline;
                let state = Connecting {
                    attempt: self,
                    saved,
                };
                if outer(deadline).is_ready() {
                    state.cancel(reply);
                    ConnectStep::Expired
                } else {
                    ConnectStep::Pending(state)
                }
            }
            done => ConnectStep::Finished(self, done),
        }
    }
}

impl Connecting {
    pub fn resume(
        self,
        readiness: impl FnOnce(&Socket, u32) -> (u8, u64),
        outer: impl FnOnce((i64, u32)) -> Poll<()>,
        reply: impl FnMut(Effect<'_>) -> i32,
    ) -> ConnectStep {
        self.attempt
            .poll_connect(self.saved.resume(readiness), outer, reply)
    }

    /// Explicit simulated drop. The single-address path has no earlier error.
    pub fn cancel(self, reply: impl FnMut(Effect<'_>) -> i32) {
        self.saved.0.dispose(reply);
    }
}
