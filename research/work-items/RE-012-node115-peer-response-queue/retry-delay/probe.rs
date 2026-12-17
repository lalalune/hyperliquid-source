use node115_peer_queue::{
    attempt::Attempt,
    connect::{
        registration::{deadline::retry::Retry, Socket},
        Handoff, Request,
    },
};
use std::{
    cell::RefCell,
    io::{self, Write},
    task::Poll,
    time::Duration,
};

struct Release<'a>(&'a RefCell<Vec<u8>>);
impl Drop for Release<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push(b'D');
    }
}
fn main() {
    let trace = RefCell::new(Vec::new());
    for a in 0..=255u8 {
        for b in [0, 1, 255] {
            for pending in 0..4 {
                for expiry in 0..=4 {
                    let first = Attempt::new([203, a, b, 19], [a, b])
                        .first_poll(-2, 999999999)
                        .unwrap();
                    let socket = Socket {
                        fd: 4,
                        words: [1, 2, 3],
                    };
                    let g = first
                        .greeting(first.complete(socket.poll(|_, _| (0, 0)), |_| 0))
                        .unwrap();
                    let send = first
                        .start_send(g, || Duration::ZERO, |_, _| || Poll::Pending)
                        .unwrap();
                    let failed = send.poll(
                        &mut &mut [][..],
                        |_| unreachable!(),
                        |s| {
                            assert_eq!(s.fd, 4);
                            trace.borrow_mut().push(b'X')
                        },
                    );
                    let mut delay = failed
                        .retry(first, |d| {
                            trace.borrow_mut().extend(d.as_secs().to_le_bytes());
                            assert_eq!(d.subsec_nanos(), 0);
                            let guard = Release(&trace);
                            let mut i = 0;
                            move || {
                                let _keep = &guard;
                                guard.0.borrow_mut().push(b'T');
                                i += 1;
                                if i > pending {
                                    Poll::Ready(())
                                } else {
                                    Poll::Pending
                                }
                            }
                        })
                        .ok()
                        .unwrap();
                    for i in 0..=pending {
                        match delay.poll(
                            |(s, n)| {
                                let mut t = trace.borrow_mut();
                                t.push(b'O');
                                t.extend(s.to_le_bytes());
                                t.extend(n.to_le_bytes());
                                if i == expiry {
                                    Poll::Ready(())
                                } else {
                                    Poll::Pending
                                }
                            },
                            |req| match req {
                                Request::Socket { .. } => {
                                    trace.borrow_mut().push(b'S');
                                    71
                                }
                                Request::Connect { fd: 71, address } => {
                                    trace.borrow_mut().extend(address);
                                    0
                                }
                                _ => unreachable!(),
                            },
                        ) {
                            Retry::Pending(saved) => {
                                trace.borrow_mut().push(b'P');
                                delay = saved
                            }
                            Retry::Expired => {
                                trace.borrow_mut().push(b'E');
                                break;
                            }
                            Retry::Reconnecting(
                                next,
                                Handoff::Register {
                                    fd: 71,
                                    interest: 3,
                                },
                            ) => {
                                trace.borrow_mut().extend(next.flags);
                                break;
                            }
                            _ => unreachable!(),
                        }
                    }
                }
            }
        }
    }
    io::stdout().write_all(&trace.into_inner()).unwrap()
}
