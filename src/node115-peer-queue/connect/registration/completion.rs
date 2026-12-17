//! Normal offline effects after 0x5cf22f0. No descriptor is accessed.
use super::{Pending, Readiness, Socket};
use crate::connect::FirstPoll;

#[derive(Debug)]
pub enum Effect<'a> {
    GetOption {
        fd: i32,
        level: i32,
        name: i32,
        value: &'a mut i32,
        length: u32,
    },
    Errno,
    /// Offset from registration word 1 to the epoll descriptor.
    EpollDelete {
        fd: i32,
        epoll_fd_offset: usize,
    },
    Close(i32),
    Release([u64; 3]),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Completion {
    Pending(Pending),
    /// Input at 0x2a026d0.
    Error(u64),
    /// Zero error word takes the fallback call at 0x2b7842f.
    MissingError,
    /// Live arguments to 0x4784d00, excluding output storage.
    Connected {
        socket: Socket,
        address: [u8; 4],
        port: u16,
    },
    /// Non-returning check at 0x2b1398b.
    InvalidDescriptor,
}

impl FirstPoll {
    /// Use readiness from this same queue attempt. Return the simulated signed
    /// result for GetOption and Errno. Cleanup results do not replace the error.
    pub fn complete(
        &self,
        readiness: Readiness,
        mut reply: impl FnMut(Effect<'_>) -> i32,
    ) -> Completion {
        let (socket, error) = match readiness {
            Readiness::Pending(saved) => return Completion::Pending(saved),
            Readiness::Failed(socket, word) => (socket, word),
            Readiness::CheckError(socket) => {
                if socket.fd == -1 {
                    return Completion::InvalidDescriptor;
                }
                let mut value = 0;
                let rc = reply(Effect::GetOption {
                    fd: socket.fd,
                    level: 1,
                    name: 4,
                    value: &mut value,
                    length: 4,
                });
                if rc == -1 {
                    value = reply(Effect::Errno);
                } else if value == 0 {
                    return Completion::Connected {
                        socket,
                        address: self.destination.ip().octets(),
                        port: self.destination.port(),
                    };
                }
                (socket, (u64::from(value as u32) << 32) | 2)
            }
        };
        socket.dispose(reply);
        if error == 0 {
            Completion::MissingError
        } else {
            Completion::Error(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        attempt::Attempt,
        connect::{Handoff, Request},
        draw::draw_with,
    };

    #[test]
    fn selected_address_and_registered_descriptor_survive_pending() {
        let mut queue = [[192, 0, 2, 75]].into();
        let poll = Attempt::new(draw_with(&mut queue, |_| 0).unwrap(), [1, 0])
            .first_poll(0, 0)
            .unwrap();
        let socket = poll
            .handoff(|op| match op {
                Request::Socket { .. } => 8,
                Request::Connect { address, .. } => {
                    assert_eq!(&address[4..8], &[192, 0, 2, 75]);
                    0
                }
                _ => unreachable!(),
            })
            .register(|_, _| [1, 17, 18], |_| unreachable!())
            .unwrap();
        let Completion::Pending(saved) =
            poll.complete(socket.poll(|_, _| (3, 0)), |_| unreachable!())
        else {
            panic!()
        };
        assert_eq!(
            poll.complete(saved.resume(|_, _| (0, 0)), |op| {
                assert!(matches!(op, Effect::GetOption { fd: 8, .. }));
                0
            }),
            Completion::Connected {
                socket: Socket {
                    words: [1, 17, 18],
                    fd: 8
                },
                address: [192, 0, 2, 75],
                port: 4001
            }
        );
    }

    #[test]
    fn stale_fd_never_reaches_option_import() {
        let socket = Handoff::Register { fd: 7, interest: 3 }
            .register(
                |fd, _| {
                    *fd = -1;
                    [0; 3]
                },
                |_| unreachable!(),
            )
            .unwrap();
        let poll = Attempt::new([0; 4], [0; 2]).first_poll(0, 0).unwrap();
        assert_eq!(
            poll.complete(socket.poll(|_, _| (1, 0)), |_| unreachable!()),
            Completion::InvalidDescriptor
        );
    }
}

pub mod greeting;

impl Socket {
    fn dispose(self, mut reply: impl FnMut(Effect<'_>) -> i32) {
        // 0x26ead80 takes the fd and leaves -1 for the caller's close guard.
        let Socket { fd, words } = self;
        if fd != -1 {
            let base = if words[0] as u8 == 0 { 0x240 } else { 0x160 };
            reply(Effect::EpollDelete {
                fd,
                epoll_fd_offset: base + 0x40,
            });
            reply(Effect::Close(fd));
        }
        reply(Effect::Release(words));
    }
}

pub mod pending;
