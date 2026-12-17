use node115_peer_queue::{
    attempt::Attempt,
    connect::registration::{deadline::Step, Socket},
};
use std::{
    cell::RefCell,
    io::{self, Write},
    task::Poll,
    time::Duration,
};

struct Writer<'a>(u8, &'a RefCell<Vec<u8>>);
impl Write for Writer<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.1.borrow_mut().push(b'W');
        match self.0 {
            0 => Ok(data.len()),
            1 => Err(io::ErrorKind::WouldBlock.into()),
            2 => Ok(0),
            _ => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        unreachable!()
    }
}

fn main() {
    let mut out = io::stdout().lock();
    for mode in 0..=255 {
        for second in [0, 1, 255] {
            for write in 0..4 {
                for chunk in [false, true] {
                    for outer in [false, true] {
                        let events = RefCell::new(Vec::new());
                        let poll = Attempt::new([203, 0, 113, 1], [mode, second])
                            .first_poll(7, 11)
                            .unwrap();
                        let socket = Socket {
                            words: [0, 55, 6],
                            fd: 11,
                        };
                        let g = poll
                            .greeting(poll.complete(socket.poll(|_, _| (0, 0)), |_| 0))
                            .unwrap();
                        let send = poll
                            .start_send(
                                g,
                                || Duration::ZERO,
                                |_, _| {
                                    || {
                                        events.borrow_mut().push(b'C');
                                        if chunk {
                                            Poll::Ready(())
                                        } else {
                                            Poll::Pending
                                        }
                                    }
                                },
                            )
                            .unwrap();
                        let result = send.poll(
                            &mut Writer(write, &events),
                            |deadline| {
                                assert_eq!(deadline, poll.deadline);
                                events.borrow_mut().push(b'O');
                                if outer {
                                    Poll::Ready(())
                                } else {
                                    Poll::Pending
                                }
                            },
                            |s| {
                                assert_eq!(s.fd, 11);
                                events.borrow_mut().push(b'X');
                            },
                        );
                        out.write_all(&events.borrow()).unwrap();
                        match result {
                            Step::Pending(_) => out.write_all(b"P").unwrap(),
                            Step::Expired => out.write_all(b"E").unwrap(),
                            Step::Retry(e) => {
                                assert_eq!(
                                    e.kind(),
                                    match write {
                                        1 => io::ErrorKind::TimedOut,
                                        2 => io::ErrorKind::WriteZero,
                                        _ => io::ErrorKind::BrokenPipe,
                                    }
                                );
                                out.write_all(b"R").unwrap();
                            }
                            Step::Receive(next) => {
                                assert_eq!(next.socket.fd, 11);
                                out.write_all(b"S").unwrap();
                                out.write_all(&next.limit.to_le_bytes()).unwrap();
                                for n in [
                                    0,
                                    999,
                                    1000,
                                    1001,
                                    3_999_999_999,
                                    4_000_000_000,
                                    4_000_000_001,
                                    u32::MAX,
                                ] {
                                    out.write_all(&[next.admits(n) as u8]).unwrap();
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
