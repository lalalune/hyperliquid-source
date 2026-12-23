//! Single-owner projection of the restart task. Scheduling, completion
//! notification and runtime ownership of the task are outside this type.
use crate::child::Request;
use std::task::Poll;

#[derive(Debug)]
pub enum Stage<R, E> {
    Running(Request),
    Finished(Result<Option<R>, E>),
    Consumed,
}

impl<R, E> Stage<R, E> {
    /// Model only the normal return at 0x2b1d649. The worker borrows the
    /// taken request. Its allocation is released before publication.
    pub fn run(&mut self, worker: impl FnOnce(&Request) -> Option<R>) {
        let Self::Running(request) = std::mem::replace(self, Self::Consumed) else {
            panic!("worker was already taken")
        };
        let output = worker(&request);
        drop(request);
        *self = Self::Finished(Ok(output));
    }

    /// Slot 3 at 0x6449b18. The caller supplies the runtime readiness
    /// decision (including waker registration), independently of the tag.
    pub fn read(&mut self, readable: bool) -> Poll<Result<Option<R>, E>> {
        if !readable {
            return Poll::Pending;
        }
        match std::mem::replace(self, Self::Consumed) {
            Self::Finished(output) => Poll::Ready(output),
            _ => panic!("JoinHandle polled after completion"),
        }
    }
}
