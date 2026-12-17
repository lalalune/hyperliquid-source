use node115_peer_queue::{attempt::Attempt, connect::registration::Socket};
use std::{
    io::{self, Write},
    time::Duration,
};

#[derive(Default)]
struct Split {
    wire: Vec<u8>,
    stop: Option<usize>,
}
impl Write for Split {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.stop == Some(self.wire.len()) {
            self.stop = None;
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let n = self.stop.map_or(data.len(), |s| s - self.wire.len());
        self.wire.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        unreachable!()
    }
}
fn main() {
    let mut out = io::stdout().lock();
    for n in 0u16..=u16::MAX {
        let poll = Attempt::new([192, 0, 2, 45], n.to_be_bytes())
            .first_poll(5, 0)
            .unwrap();
        let socket = Socket {
            words: [1, 2, 9],
            fd: 4,
        };
        let g = poll
            .greeting(poll.complete(socket.poll(|_, _| (0, 0)), |_| 0))
            .unwrap();
        let mut calls = 0;
        let mut deadline = Duration::ZERO;
        let mut sink = Split {
            stop: Some(n as usize % 8),
            ..Default::default()
        };
        {
            let mut sender = g
                .sender(
                    || Duration::new(12, 999_999_999),
                    |index, at| {
                        assert_eq!(index, 0);
                        calls += 1;
                        deadline = at;
                        || std::task::Poll::Pending
                    },
                )
                .unwrap();
            sender.poll(&mut sink).unwrap();
            assert_eq!(sink.wire.len(), n as usize % 8);
            assert!(!sender.is_released());
            sender.poll(&mut sink).unwrap();
            assert!(sender.is_released());
            out.write_all(&sender.charged().to_le_bytes()).unwrap();
        }
        assert_eq!(calls, 1);
        out.write_all(&deadline.as_nanos().to_le_bytes()).unwrap();
        out.write_all(&sink.wire).unwrap();
    }
}
