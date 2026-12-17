use node115_peer_queue::{
    attempt::Attempt,
    connect::{
        registration::{
            completion::{Completion, Effect},
            deadline::retry::{ConnectError, Next, Retry},
            Socket,
        },
        Request,
    },
};
use std::{
    cell::RefCell,
    io::{self, Write},
    task::Poll,
};
struct Converted<'a>(&'a RefCell<Vec<u8>>);
impl Drop for Converted<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push(b'D');
    }
}
fn main() {
    let log = RefCell::new(Vec::new());
    for mode in 0..=255 {
        for error in [0u64, 1, 2, 0x6f00000002, u64::MAX] {
            let mut attempt = Attempt::new([192, 0, 2, mode], [mode, 91])
                .first_poll(0, 17)
                .unwrap();
            let mut socket = Socket {
                fd: 19,
                words: [1, 2, 3],
            };
            for round in 0..3 {
                let ready = socket.poll(|_, _| match round {
                    0 => (2, error),
                    _ => (0, 0),
                });
                let result = attempt.complete(ready, |e| {
                    match e {
                        Effect::GetOption { value, .. } => {
                            log.borrow_mut().push(b'G');
                            if round == 1 {
                                *value = 111
                            }
                        }
                        Effect::EpollDelete { .. } => log.borrow_mut().push(b'E'),
                        Effect::Close(_) => log.borrow_mut().push(b'C'),
                        Effect::Release(_) => log.borrow_mut().push(b'R'),
                        _ => unreachable!(),
                    }
                    0
                });
                match attempt.after_connect(
                    result,
                    |e| {
                        let mut t = log.borrow_mut();
                        match e {
                            ConnectError::Word(w) => {
                                t.push(b'W');
                                t.extend(w.to_le_bytes())
                            }
                            ConnectError::Resolution { kind, message } => {
                                t.push(kind);
                                t.extend(message.as_bytes())
                            }
                        }
                        Converted(&log)
                    },
                    |addr, e| {
                        let mut t = e.0.borrow_mut();
                        t.extend(addr.ip().octets());
                        t.extend(addr.port().to_be_bytes())
                    },
                    |duration| {
                        log.borrow_mut().extend(duration.as_secs().to_le_bytes());
                        || Poll::Ready(())
                    },
                ) {
                    Next::Wait(delay) => {
                        let Retry::Reconnecting(saved, h) = delay.poll(
                            |_| unreachable!(),
                            |req| match req {
                                Request::Socket { .. } => 21,
                                Request::Connect { address, .. } => {
                                    log.borrow_mut().extend(address);
                                    0
                                }
                                _ => unreachable!(),
                            },
                        ) else {
                            panic!()
                        };
                        attempt = saved;
                        socket = h.register(|_, _| [1, 2, 3], |_| unreachable!()).unwrap();
                    }
                    Next::Send(saved, g) => {
                        assert_eq!(round, 2);
                        assert_eq!(g.socket.fd, 21);
                        log.borrow_mut().extend(g.payload);
                        log.borrow_mut().extend(saved.deadline.0.to_le_bytes());
                        break;
                    }
                    _ => unreachable!(),
                }
            }
        }
    }
    let a = Attempt::new([1; 4], [0, 1]).first_poll(0, 0).unwrap();
    let saved = Socket {
        words: [1; 3],
        fd: 1,
    }
    .poll(|_, _| (3, 0));
    let pending = a.complete(saved, |_| unreachable!());
    assert!(matches!(
        a.after_connect(
            pending,
            |_| unreachable!(),
            |_, _| unreachable!(),
            |_| unreachable!()
        ),
        Next::Unhandled(_, Completion::Pending(_))
    ));
    io::stdout().write_all(&log.into_inner()).unwrap()
}
