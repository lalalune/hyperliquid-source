//! Outer queue arbitration while sending a greeting. Normal helper returns
//! only. The timer callback includes scheduler admission and driver polling.
use super::{completion::greeting::Greeting, Socket};
use crate::connect::FirstPoll;
use node115_owned_frame_send::{Poll as WritePoll, TimedSender};
use std::{
    io::{self, Write},
    task::Poll,
    time::Duration,
};

pub struct Sending<F, T> {
    sender: TimedSender<F, T>,
    greeting: Greeting,
    deadline: (i64, u32),
}

/// Inputs for the next receiver. The wire bound excludes the five header bytes.
#[derive(Debug, PartialEq, Eq)]
pub struct Receive {
    pub socket: Socket,
    pub limit: u64,
    mode: u8,
}
impl Receive {
    pub fn admits(&self, length: u32) -> bool {
        u64::from(length) <= self.limit
    }
}

pub enum Step<S> {
    Pending(S),
    Receive(Receive),
    /// Release completed, before the retry delay poll.
    Retry(io::Error),
    /// Queue timeout branch after cancelling the suspended send.
    Expired,
}

impl FirstPoll {
    /// Use the greeting built from this same attempt.
    pub fn start_send<T>(
        &self,
        greeting: Greeting,
        now: impl FnMut() -> Duration,
        arm: impl FnMut(usize, Duration) -> T,
    ) -> io::Result<Sending<impl FnMut(usize) -> T, T>>
    where
        T: FnMut() -> Poll<()>,
    {
        let sender = greeting.sender(now, arm)?;
        Ok(Sending {
            sender,
            greeting,
            deadline: self.deadline,
        })
    }
}

impl<F, T> Sending<F, T>
where
    F: FnMut(usize) -> T,
    T: FnMut() -> Poll<()>,
{
    /// Poll the outer deadline only after the sender itself suspends.
    /// Release represents the stream drop helper, without host descriptor I/O.
    pub fn poll(
        mut self,
        writer: &mut impl Write,
        outer: impl FnOnce((i64, u32)) -> Poll<()>,
        release: impl FnOnce(Socket),
    ) -> Step<Self> {
        let result = self.sender.poll(writer);
        if matches!(result, Ok(WritePoll::Pending)) && outer(self.deadline).is_pending() {
            return Step::Pending(self);
        }
        drop(self.sender);
        let Greeting {
            socket, payload, ..
        } = self.greeting;
        let mode = payload[0];
        drop(payload);
        match result {
            Ok(WritePoll::Complete) => Step::Receive(Receive {
                socket,
                mode,
                limit: if mode == 0 { 1000 } else { 4_000_000_000 },
            }),
            Ok(WritePoll::Pending) => {
                release(socket);
                Step::Expired
            }
            Err(error) => {
                release(socket);
                Step::Retry(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attempt::Attempt;
    use std::cell::Cell;

    struct Block;
    impl Write for Block {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            unreachable!()
        }
    }

    #[test]
    fn suspended_send_resumes_before_outer_expiry() {
        let poll = Attempt::new([192, 0, 2, 11], [1, 0])
            .first_poll(3, 45)
            .unwrap();
        let socket = Socket {
            words: [1, 2, 3],
            fd: 4,
        };
        let ready = poll.complete(socket.poll(|_, _| (0, 0)), |_| 0);
        let g = poll.greeting(ready).unwrap();
        let arms = Cell::new(0);
        let sending = poll
            .start_send(
                g,
                || Duration::ZERO,
                |_, _| {
                    arms.set(arms.get() + 1);
                    || Poll::Pending
                },
            )
            .unwrap();
        let Step::Pending(saved) = sending.poll(
            &mut Block,
            |deadline| {
                assert_eq!(deadline, (63, 45));
                Poll::Pending
            },
            |_| unreachable!(),
        ) else {
            panic!()
        };
        let mut wire = Vec::new();
        let Step::Receive(next) = saved.poll(&mut wire, |_| unreachable!(), |_| unreachable!())
        else {
            panic!()
        };
        assert_eq!(wire, [0, 0, 0, 3, 0, 1, 0, 0]);
        assert_eq!(arms.get(), 1);
        assert_eq!(next.socket.fd, 4);
        assert!(next.admits(4_000_000_000));
        assert!(!next.admits(4_000_000_001));
    }
}

pub mod receive;
pub mod retry;
