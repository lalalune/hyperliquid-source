//! Queue greeting on normal allocation and successful stream construction.
use super::{Completion, Socket};
use crate::connect::FirstPoll;

/// Writer at 0x2cd8270. The first two words are opaque to this operation.
#[repr(C)]
pub struct Writer {
    pub context: [usize; 2],
    pub bytes: Vec<u8>,
}

/// Project the successful result to its initialized tag word. The serializer
/// receives a reference to the borrowed pair, including on vector growth.
#[inline(never)]
pub fn append<'a>(tag: &'a mut u64, pair: &&[u8; 2], writer: &mut Writer) -> &'a mut u64 {
    writer.bytes.extend_from_slice(&[pair[0]]);
    writer.bytes.extend_from_slice(&[pair[1]]);
    writer.bytes.extend_from_slice(&[0]);
    *tag = 8;
    tag
}

/// Live inputs at the first 0x2b7a290 poll, before transport framing.
#[derive(Debug, PartialEq)]
pub struct Greeting {
    pub socket: Socket,
    pub address: [u8; 4],
    pub port: u16,
    pub payload: Vec<u8>,
    /// Supplied word at sender +8. The queue selector overrides it for each chunk.
    pub timeout_seconds: f64,
}

impl FirstPoll {
    /// Consume a completion from this attempt. Only success moves the stream.
    pub fn greeting(&self, completion: Completion) -> Result<Greeting, Completion> {
        let Completion::Connected {
            socket,
            address,
            port,
        } = completion
        else {
            return Err(completion);
        };
        let mut writer = Writer {
            context: [0; 2],
            bytes: Vec::with_capacity(3),
        };
        let mut tag = 0;
        append(&mut tag, &&self.flags, &mut writer);
        debug_assert_eq!(tag, 8);
        Ok(Greeting {
            socket,
            address,
            port,
            payload: writer.bytes,
            timeout_seconds: 60.0,
        })
    }
}

use node115_owned_frame_send::{chunk_deadlines, TimedSender};
use std::{borrow::Cow, io, task::Poll, time::Duration};

impl Greeting {
    /// Construct the uncompressed three-byte greeting sender. Its fixed zero
    /// selector loads 20 seconds at 0x2b7b297. Keep the outer attempt deadline
    /// separate. The caller retains the connected socket and payload on suspend.
    pub fn sender<T>(
        &self,
        now: impl FnMut() -> Duration,
        arm: impl FnMut(usize, Duration) -> T,
    ) -> io::Result<TimedSender<impl FnMut(usize) -> T, T>>
    where
        T: FnMut() -> Poll<()>,
    {
        if self.payload.len() != 3 || self.payload[2] != 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        TimedSender::from_selected(
            Cow::Borrowed(&self.payload),
            chunk_deadlines(Duration::from_secs(20), now, arm),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attempt::Attempt;

    #[test]
    fn resume_transfers_socket_with_short_outer_deadline() {
        let poll = Attempt::new([192, 0, 2, 1], [0, 1])
            .first_poll(10, 7)
            .unwrap();
        let socket = Socket {
            words: [0, 4, 6],
            fd: 15,
        };
        let saved = poll.complete(socket.poll(|_, _| (3, 0)), |_| unreachable!());
        let Err(Completion::Pending(saved)) = poll.greeting(saved) else {
            panic!()
        };
        let ready = poll.complete(saved.resume(|_, _| (0, 0)), |_| 0);
        let greeting = poll.greeting(ready).unwrap();
        assert_eq!(greeting.payload, [0, 1, 0]);
        assert_eq!(greeting.socket.fd, 15);
        assert_eq!(poll.deadline, (15, 7));
        assert_eq!(greeting.timeout_seconds, 60.0);
        assert_eq!(
            poll.greeting(Completion::Error(5)),
            Err(Completion::Error(5))
        );
    }
}
