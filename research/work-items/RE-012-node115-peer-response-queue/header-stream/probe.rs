use net_utils::{tcp::asynchronous::Stream, Direction};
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
use std::{
    io,
    net::Ipv4Addr,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Wake, Waker},
};
use tokio::io::{AsyncRead, ReadBuf};
#[derive(Default)]
struct Signals(AtomicUsize);
impl Wake for Signals {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}
struct Input<'a> {
    bytes: [u8; 5],
    pos: usize,
    pauses: u8,
    stop: usize,
    route: u8,
    events: &'a RefCell<Vec<u8>>,
}
impl AsyncRead for Input<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        assert_eq!(buf.remaining(), 5 - s.pos);
        s.events.borrow_mut().push(b'0' + buf.remaining() as u8);
        let bit = 1 << s.pos;
        if s.pauses & bit != 0 {
            s.pauses ^= bit;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if s.pos == s.stop {
            return match s.route {
                1 => Poll::Ready(Ok(())),
                2 => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                _ => panic!(),
            };
        }
        buf.put_slice(&s.bytes[s.pos..=s.pos]);
        s.pos += 1;
        Poll::Ready(Ok(()))
    }
}

fn main() {
    for mode in [0, 1] {
        for bytes in [
            [0, 0, 0, 0, 1],
            [0, 0, 3, 232, 2],
            [0, 0, 3, 233, 1],
            [238, 107, 40, 0, 1],
            [238, 107, 40, 1, 255],
        ] {
            for pauses in 0u8..32 {
                for case in 0..=13 {
                    let (stop, route) = match case {
                        0 => (5, 0),
                        1..=5 => (case - 1, 1),
                        6..=10 => (case - 6, 2),
                        _ => (5, case as u8),
                    };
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
                    let log = RefCell::new(vec![]);
                    let mut stream = Stream::new(
                        Input {
                            bytes,
                            pos: 0,
                            pauses,
                            stop,
                            route,
                            events: &log,
                        },
                        Ipv4Addr::new(192, 0, 2, 9),
                        4001,
                    );
                    let before = stream.totals(Direction::In).requested;
                    let signals = Arc::new(Signals::default());
                    let waker = Waker::from(signals.clone());
                    let mut cx = Context::from_waker(&waker);
                    let event = |b| log.borrow_mut().push(b);
                    {
                        let mut h = rx.start_async_header(
                            &a,
                            || (10, 0),
                            |at| {
                                assert_eq!(at, Some((50, 0)));
                                (
                                    (),
                                    std::future::poll_fn(|ctx| {
                                        assert!(ctx.waker().will_wake(&waker));
                                        event(b'I');
                                        if route == 11 {
                                            Poll::Ready(())
                                        } else {
                                            Poll::Pending
                                        }
                                    }),
                                )
                            },
                            Box::pin(stream.read_header()),
                            |s| {
                                assert_eq!(s.fd, 19);
                                event(b'S')
                            },
                        );
                        loop {
                            match h.poll_async(
                                &mut cx,
                                |at, ctx| {
                                    assert!(ctx.waker().will_wake(&waker));
                                    assert_eq!(at, a.deadline);
                                    event(b'O');
                                    if route == 12 {
                                        Poll::Ready(())
                                    } else {
                                        Poll::Pending
                                    }
                                },
                                |_| event(b'E'),
                            ) {
                                Outcome::Pending(next) => {
                                    h = next;
                                    if route == 13 {
                                        drop(h);
                                        break;
                                    }
                                    continue;
                                }
                                Outcome::Expired => event(b'X'),
                                Outcome::Failed(s, e) => {
                                    assert_eq!(s.fd, 19);
                                    match e {
                                        Failure::Read(err) => {
                                            if route == 1 {
                                                assert_eq!(err.to_string(), "early eof");
                                                event(b'F')
                                            } else {
                                                assert_eq!(
                                                    err.downcast_ref::<io::Error>().unwrap().kind(),
                                                    io::ErrorKind::ConnectionReset
                                                );
                                                event(b'R')
                                            }
                                        }
                                        Failure::Timeout => event(b'T'),
                                        Failure::TooLong(len) => {
                                            event(b'L');
                                            log.borrow_mut().extend(len.to_be_bytes())
                                        }
                                    }
                                }
                                Outcome::Body {
                                    receive,
                                    length,
                                    transform,
                                } => {
                                    assert_eq!(receive.socket.fd, 19);
                                    event(if transform { b'Y' } else { b'N' });
                                    log.borrow_mut().extend(length.to_be_bytes())
                                }
                            }
                            break;
                        }
                    }
                    let delta = stream.totals(Direction::In).requested - before;
                    use std::io::Write;
                    let mut out = io::stdout().lock();
                    out.write_all(&log.borrow()).unwrap();
                    out.write_all(&[
                        delta.try_into().unwrap(),
                        signals.0.load(Ordering::Relaxed) as u8,
                    ])
                    .unwrap();
                }
            }
        }
    }
}
