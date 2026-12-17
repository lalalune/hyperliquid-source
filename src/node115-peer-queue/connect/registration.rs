//! Offline registration and readiness at 0x2b13800. The saved self-pointer
//! is represented by borrowing the same logical socket on each poll.
use super::Handoff;

#[derive(Debug, PartialEq, Eq)]
pub struct Socket {
    pub words: [u64; 3],
    pub fd: i32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Pending(Socket);

impl Pending {
    /// Inner to outer, relative to the 0x2b782e0 state.
    pub fn saved_tags(&self) -> [(usize, u8); 4] {
        [(0xbc, 3), (0xc0, 3), (0x60, 4), (0xe8, 3)]
    }

    pub fn resume(self, poll: impl FnOnce(&Socket, u32) -> (u8, u64)) -> Readiness {
        self.0.poll(poll)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Readiness {
    Pending(Pending),
    /// The registered socket still requires cleanup on this edge.
    Failed(Socket, u64),
    CheckError(Socket),
}

impl Socket {
    pub fn poll(self, poll: impl FnOnce(&Socket, u32) -> (u8, u64)) -> Readiness {
        // Result byte +9 controls dispatch. The first word is live only on error.
        match poll(&self, 1) {
            (3, _) => Readiness::Pending(Pending(self)),
            (2, error) => Readiness::Failed(self, error),
            _ => Readiness::CheckError(self),
        }
    }
}

impl Handoff {
    /// Simulate normal returns. A registration error closes the post-call
    /// descriptor immediately. An earlier socket/connect error passes through.
    pub fn register(
        self,
        register: impl FnOnce(&mut i32, u32) -> [u64; 3],
        close: impl FnOnce(i32),
    ) -> Result<Socket, u64> {
        match self {
            Self::Error(error) => Err(error),
            Self::Register { mut fd, interest } => {
                let words = register(&mut fd, interest);
                if words[0] == 2 {
                    close(fd);
                    Err(words[1])
                } else {
                    Ok(Socket { words, fd })
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{attempt::Attempt, connect::Request};

    #[test]
    fn in_progress_can_suspend_twice_before_readiness_error() {
        let handoff = Attempt::new([192, 0, 2, 7], [0, 1])
            .first_poll(1, 2)
            .unwrap()
            .handoff(|op| match op {
                Request::Socket { .. } => 7,
                Request::Connect { .. } => -1,
                Request::Errno => 115,
                Request::Close(_) => unreachable!(),
            });
        let socket = handoff
            .register(|_, _| [1, 8, 9], |_| unreachable!())
            .unwrap();
        let mut result = socket.poll(|_, _| (3, 99));
        for tag in [3, 2] {
            let Readiness::Pending(saved) = result else {
                panic!()
            };
            result = saved.resume(|socket, mode| {
                assert_eq!((socket.fd, socket.words, mode), (7, [1, 8, 9], 1));
                (tag, 42)
            });
        }
        assert!(matches!(result, Readiness::Failed(_, 42)));
    }

    #[test]
    fn prior_failure_has_no_second_close() {
        assert_eq!(
            Handoff::Error(9).register(|_, _| unreachable!(), |_| unreachable!()),
            Err(9)
        );
    }
}

pub mod completion;
pub mod deadline;
