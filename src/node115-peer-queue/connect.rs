//! Fresh gossip connection after normal timer construction. Only the queue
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
        Some(FirstPoll {
            destination: SocketAddrV4::new(Ipv4Addr::from(self.key), 4001),
            flags: self.flags,
            deadline: self.deadline(seconds, nanos)?,
        })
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
