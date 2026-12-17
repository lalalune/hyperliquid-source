//! Fresh gossip connection with a supplied timer clock. Only the queue
//! caller at 0x2cc5265 supplies the fixed selector modeled here.
use crate::attempt::Attempt;
use std::net::{Ipv4Addr, SocketAddrV4};

#[derive(Debug, PartialEq, Eq)]
pub struct FirstPoll {
    pub destination: SocketAddrV4,
    pub flags: [u8; 2],
    pub deadline: (i64, u32),
}

impl Attempt {
    /// Use the builder clock sample. The overflow fallback is outside this path.
    pub fn first_poll(&self, seconds: i64, nanos: u32) -> Option<FirstPoll> {
        Some(self.with_deadline(self.deadline(seconds, nanos)?))
    }

    /// Start at the builder sample (0x2b14546), after caller timing.
    /// Supply normalized signed clock readings and assume a valid timer context.
    /// A second overflow panics in the fallback before a poll can be built.
    pub fn first_poll_with_clock(&self, mut now: impl FnMut() -> (i64, u32)) -> FirstPoll {
        let (seconds, nanos) = now();
        let deadline = self.deadline(seconds, nanos).unwrap_or_else(|| {
            // 0x5cf1ef0 samples again. Both parts of the first sample are discarded.
            let (fresh, fraction) = now();
            let expiry = fresh
                .checked_add(946_080_000)
                .expect("overflow when adding duration to instant");
            (expiry, fraction)
        });
        self.with_deadline(deadline)
    }

    fn with_deadline(&self, deadline: (i64, u32)) -> FirstPoll {
        FirstPoll {
            destination: SocketAddrV4::new(Ipv4Addr::from(self.key), 4001),
            flags: self.flags,
            deadline,
        }
    }
}

impl FirstPoll {
    /// Bytes supplied to the Linux x86-64 connect import after socket creation.
    pub fn sockaddr(&self) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[..2].copy_from_slice(&2u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&self.destination.port().to_be_bytes());
        bytes[4..8].copy_from_slice(&self.destination.ip().octets());
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{current, draw::draw_with};

    #[test]
    fn resample_only_after_signed_overflow() {
        for (mode, delta) in [(0, 5), (1, 60), (255, 60)] {
            let attempt = Attempt::new([192, 0, 2, 1], [mode, 7]);
            let last = i64::MAX - delta;
            let mut samples = [(last, 999_999_999), (last + 1, 42), (-1, 17)].into_iter();
            let mut now = || samples.next().unwrap();
            let normal = attempt.first_poll_with_clock(&mut now);
            assert_eq!(normal.deadline, (i64::MAX, 999_999_999));
            let recovered = attempt.first_poll_with_clock(now);
            assert_eq!(recovered.deadline, (946_079_999, 17));
            assert_eq!(recovered.destination, normal.destination);
            assert_eq!(recovered.flags, [mode, 7]);
            assert_eq!(samples.next(), None);
        }
    }

    #[test]
    #[should_panic(expected = "overflow when adding duration to instant")]
    fn monotonically_increasing_samples_can_overflow_twice() {
        let mut samples = [(i64::MAX - 1, 0), (i64::MAX, 1)].into_iter();
        Attempt::new([0; 4], [0; 2]).first_poll_with_clock(|| samples.next().unwrap());
    }

    #[test]
    fn selected_key_reaches_the_ipv4_argument_in_storage_order() {
        let mut queue = [[1; 4], [203, 0, 113, 9]].into();
        let key = draw_with(&mut queue, |_| 0).unwrap();
        let mut slot = [255; 5];
        current::publish(&mut slot, key);
        let attempt = Attempt::new(key, [1, 0]);
        let poll = attempt.first_poll(-1, 42).unwrap();
        assert_eq!(poll.deadline, (59, 42));
        assert_eq!(poll.flags, [1, 0]);
        assert_eq!(
            poll.sockaddr(),
            [2, 0, 15, 161, 203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(&poll.sockaddr()[4..8], &slot[1..]);
        assert_eq!(attempt.first_poll(i64::MAX - 59, 42), None);
    }
}

/// Offline requests on the fresh IPv4 path. The model never opens or closes
/// a descriptor. Supply the signed return value for each requested operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Socket {
        family: i32,
        kind: i32,
        protocol: i32,
    },
    Connect {
        fd: i32,
        address: [u8; 16],
    },
    Errno,
    Close(i32),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Handoff {
    /// Input to 0x5cf24b0. The connection may still be in progress.
    Register { fd: i32, interest: u32 },
    /// Argument of 0x2a026d0, before error conversion.
    Error(u64),
}

impl FirstPoll {
    /// Project normal returns up to registration or error conversion. Assumes
    /// the intervening context lookup succeeds and cleanup returns normally.
    pub fn handoff(&self, mut reply: impl FnMut(Request) -> i32) -> Handoff {
        let error = |errno: i32| Handoff::Error((u64::from(errno as u32) << 32) | 2);
        let fd = reply(Request::Socket {
            family: 2,
            kind: 0x80801,
            protocol: 0,
        });
        if fd < 0 {
            return error(reply(Request::Errno));
        }
        if reply(Request::Connect {
            fd,
            address: self.sockaddr(),
        }) < 0
        {
            let errno = reply(Request::Errno);
            if errno != 115 {
                let result = error(errno);
                reply(Request::Close(fd));
                return result;
            }
        }
        Handoff::Register { fd, interest: 3 }
    }
}

#[cfg(test)]
mod ownership {
    use super::*;

    #[test]
    fn failure_keeps_original_errno_across_failed_close() {
        let poll = Attempt::new([192, 0, 2, 7], [0, 1])
            .first_poll(0, 0)
            .unwrap();
        let mut script = [
            (
                Request::Socket {
                    family: 2,
                    kind: 0x80801,
                    protocol: 0,
                },
                0,
            ),
            (
                Request::Connect {
                    fd: 0,
                    address: poll.sockaddr(),
                },
                -1,
            ),
            (Request::Errno, 111),
            (Request::Close(0), -1),
        ]
        .into_iter();
        assert_eq!(
            poll.handoff(|op| {
                let (expected, value) = script.next().unwrap();
                assert_eq!(op, expected);
                value
            }),
            Handoff::Error(0x6f00000002)
        );
        assert_eq!(script.next(), None);
    }

    #[test]
    fn only_connect_accepts_in_progress() {
        let poll = Attempt::new([0; 4], [1; 2]).first_poll(0, 0).unwrap();
        for (fd, result) in [
            (-1, Handoff::Error(0x7300000002)),
            (
                42,
                Handoff::Register {
                    fd: 42,
                    interest: 3,
                },
            ),
        ] {
            assert_eq!(
                poll.handoff(|op| match op {
                    Request::Socket { .. } => fd,
                    Request::Connect { .. } => -1,
                    Request::Errno => 115,
                    Request::Close(_) => panic!(),
                }),
                result
            );
        }
    }
}

pub mod registration;
