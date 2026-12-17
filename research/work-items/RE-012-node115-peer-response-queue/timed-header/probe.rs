use node115_peer_queue::{
    attempt::Attempt,
    connect::registration::{
        completion::pending::ConnectStep,
        deadline::{
            receive::header::{Failure, Outcome},
            Step,
        },
        Socket,
    },
};
use std::{cell::RefCell, task::Poll, time::Duration};
struct Witness<'a>(&'a RefCell<Vec<u8>>, u8);
impl Drop for Witness<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push(self.1)
    }
}
fn main() {
    for mode in [0, 1, 255] {
        for seconds in [10, i64::MAX - 40, i64::MAX - 39] {
            for stalls in [0, 2] {
                for route in 0..5 {
                    for (length, marker) in [
                        (0, 1),
                        (1000, 2),
                        (1001, 0),
                        (4_000_000_000, 255),
                        (4_000_000_001, 1),
                    ] {
                        let log = RefCell::new(vec![]);
                        let event = |b| log.borrow_mut().push(b);
                        let a = Attempt::new([192, 0, 2, 9], [mode, 91])
                            .first_poll(0, 17)
                            .unwrap();
                        let socket = Socket {
                            words: [11, 22, 33],
                            fd: 19,
                        };
                        let ConnectStep::Finished(a, c) =
                            a.poll_connect(socket.poll(|_, _| (0, 0)), |_| unreachable!(), |_| 0)
                        else {
                            panic!()
                        };
                        let send = a
                            .start_send(
                                a.greeting(c).unwrap(),
                                || Duration::ZERO,
                                |_, _| || Poll::Pending,
                            )
                            .unwrap();
                        let mut wire = Vec::new();
                        let Step::Receive(rx) =
                            send.poll(&mut wire, |_| unreachable!(), |_| unreachable!())
                        else {
                            panic!()
                        };
                        let mut samples = [(-1, 21), (seconds, 999999999)].into_iter();
                        let mut n = 0;
                        let mut t = 0;
                        let mut h = rx.start_header(
                            &a,
                            || {
                                event(b'C');
                                samples.next().unwrap()
                            },
                            |at| {
                                println!("{at:?}");
                                let timer = Witness(&log, b'T');
                                (Witness(&log, b'D'), move || {
                                    let _keep = &timer;
                                    event(b'I');
                                    t += 1;
                                    if t > stalls && route <= 2 {
                                        Poll::Ready(())
                                    } else {
                                        Poll::Pending
                                    }
                                })
                            },
                            |s| {
                                assert_eq!(s.fd, 19);
                                event(b'P');
                                n += 1;
                                if n <= stalls || route >= 2 {
                                    Poll::Pending
                                } else if route == 1 {
                                    Poll::Ready(Err(11))
                                } else {
                                    Poll::Ready(Ok((length, marker)))
                                }
                            },
                            |s| {
                                assert_eq!(s.fd, 19);
                                event(b'S')
                            },
                        );
                        for pass in 0..=stalls {
                            match h.poll(
                                |at| {
                                    assert_eq!(at, a.deadline);
                                    event(b'O');
                                    if pass == stalls && route == 3 {
                                        Poll::Ready(())
                                    } else {
                                        Poll::Pending
                                    }
                                },
                                |at| {
                                    assert_eq!(at, (-1, 21));
                                    event(b'E')
                                },
                            ) {
                                Outcome::Pending(next) => {
                                    h = next;
                                    if pass == stalls {
                                        drop(h);
                                        break;
                                    }
                                    continue;
                                }
                                Outcome::Expired => event(b'X'),
                                Outcome::Failed(s, e) => {
                                    assert_eq!(s.fd, 19);
                                    event(match e {
                                        Failure::Read(11) => b'R',
                                        Failure::Timeout => b'F',
                                        Failure::TooLong(l) if l == length => b'L',
                                        _ => panic!(),
                                    })
                                }
                                Outcome::Body {
                                    receive,
                                    length: l,
                                    transform,
                                } => {
                                    assert_eq!(receive.socket.fd, 19);
                                    assert_eq!(length, l);
                                    event(if transform { b'1' } else { b'0' })
                                }
                            }
                            break;
                        }
                        println!("{}", String::from_utf8(log.borrow().clone()).unwrap());
                    }
                }
            }
        }
    }
}
