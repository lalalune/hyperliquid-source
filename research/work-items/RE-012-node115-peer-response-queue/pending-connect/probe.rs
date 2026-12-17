use node115_peer_queue::{
    attempt::Attempt,
    connect::registration::{
        completion::{pending::ConnectStep, Completion, Effect},
        Socket,
    },
};
use std::{
    cell::RefCell,
    io::{self, Write},
    task::Poll,
};
fn main() {
    let log = RefCell::new(Vec::new());
    for mode in [0, 1] {
        for kind in 0..=255u64 {
            for fd in [-1, 0, 19, i32::MAX] {
                for route in 0..5 {
                    let attempt = Attempt::new([192, 0, 2, 1], [mode, 91])
                        .first_poll(0, 17)
                        .unwrap();
                    let words = [kind, 22, 33];
                    let socket = Socket { fd, words };
                    let log = &log;
                    let outer = |expire| {
                        move |(s, n): (i64, u32)| {
                            assert_eq!(n, 17);
                            log.borrow_mut().push(s as u8);
                            if expire {
                                Poll::Ready(())
                            } else {
                                Poll::Pending
                            }
                        }
                    };
                    let effects = |e: Effect<'_>| {
                        let mut t = log.borrow_mut();
                        match e {
                            Effect::EpollDelete {
                                fd: f,
                                epoll_fd_offset: o,
                            } => {
                                assert_eq!(f, fd);
                                t.extend((o as u16).to_le_bytes())
                            }
                            Effect::Close(f) => {
                                assert_eq!(f, fd);
                                t.push(b'C')
                            }
                            Effect::Release(w) => {
                                assert_eq!(w, words);
                                t.push(b'R')
                            }
                            Effect::GetOption { fd: f, .. } => {
                                assert_eq!(f, fd);
                                t.push(b'G');
                                return 0;
                            }
                            _ => panic!(),
                        }
                        -1
                    };
                    let first = attempt.poll_connect(
                        socket.poll(|_, _| (3, 42)),
                        outer(route == 0),
                        effects,
                    );
                    let step = match first {
                        ConnectStep::Pending(saved) => {
                            log.borrow_mut().push(b'P');
                            if route == 1 {
                                saved.cancel(effects);
                                continue;
                            }
                            saved.resume(
                                |s, i| {
                                    assert_eq!((s.fd, s.words, i), (fd, words, 1));
                                    ([3, 2, 0][route - 2], 99)
                                },
                                outer(true),
                                effects,
                            )
                        }
                        other => other,
                    };
                    match step {
                        ConnectStep::Expired => log.borrow_mut().push(b'X'),
                        ConnectStep::Finished(_, Completion::InvalidDescriptor) => {
                            log.borrow_mut().push(b'I')
                        }
                        ConnectStep::Finished(_, Completion::Error(99)) => {
                            log.borrow_mut().push(b'E')
                        }
                        ConnectStep::Finished(a, c) => {
                            log.borrow_mut().extend(a.greeting(c).unwrap().payload)
                        }
                        _ => panic!(),
                    }
                }
            }
        }
    }
    io::stdout().write_all(&log.into_inner()).unwrap()
}
