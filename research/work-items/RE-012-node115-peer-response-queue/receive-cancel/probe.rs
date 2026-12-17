use node115_peer_queue::{
    attempt::Attempt,
    connect::registration::{
        completion::pending::ConnectStep,
        deadline::{receive::SuspendedRead, Step},
        Socket,
    },
};
use std::{
    cell::RefCell,
    io::Write,
    panic::{catch_unwind, AssertUnwindSafe},
    task::Poll,
    time::Duration,
};

struct Resource<'a>(&'a RefCell<Vec<u8>>, u8, u8);
impl Drop for Resource<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push(self.1);
        if self.1 == self.2 {
            panic!("injected")
        }
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let trace = RefCell::new(Vec::new());
    let log = &trace;
    for mode in [0, 1] {
        for capacity in [None, Some(0), Some(1), Some(4096)] {
            for route in 0..3 {
                for fault in [0, b'D', b'T', b'S'] {
                    let attempt = Attempt::new([192, 0, 2, 9], [mode, 91])
                        .first_poll(0, 17)
                        .unwrap();
                    let socket = Socket {
                        words: [11, 22, 33],
                        fd: 19,
                    };
                    let ConnectStep::Finished(a, c) =
                        attempt.poll_connect(socket.poll(|_, _| (0, 0)), |_| unreachable!(), |_| 0)
                    else {
                        panic!()
                    };
                    let greeting = a.greeting(c).unwrap();
                    let send = a
                        .start_send(greeting, || Duration::ZERO, |_, _| || Poll::Pending)
                        .unwrap();
                    let mut wire = Vec::new();
                    let Step::Receive(rx) =
                        send.poll(&mut wire, |_| unreachable!(), |_| unreachable!())
                    else {
                        panic!()
                    };
                    log.borrow_mut().extend(wire);
                    let resource = |id| Resource(log, id, fault);
                    let read = match capacity {
                        None => SuspendedRead::Header(resource(b'D'), resource(b'T')),
                        Some(n) => SuspendedRead::Body(
                            resource(b'D'),
                            resource(b'T'),
                            (
                                Vec::<u8>::with_capacity(n),
                                (n != 0).then(|| resource(b'B')),
                            ),
                        ),
                    };
                    let release = |s: Socket| {
                        assert_eq!((s.fd, s.words), (19, [11, 22, 33]));
                        drop(resource(b'S'))
                    };
                    let outer = |expired| {
                        move |(s, n): (i64, u32)| {
                            assert_eq!(n, 17);
                            log.borrow_mut().push(s as u8);
                            if expired {
                                Poll::Ready(())
                            } else {
                                Poll::Pending
                            }
                        }
                    };
                    let failed = catch_unwind(AssertUnwindSafe(|| {
                        let Some(saved) = rx.suspend(&a, read, outer(route == 0), release) else {
                            return;
                        };
                        for (offset, value) in saved.saved_tags() {
                            log.borrow_mut().extend((offset as u16).to_le_bytes());
                            log.borrow_mut().push(value);
                        }
                        if route == 2 {
                            let (rx, read, release) = saved.resume();
                            log.borrow_mut().extend(rx.limit.to_le_bytes());
                            assert!(rx.suspend(&a, read, outer(true), release).is_none());
                        }
                    }))
                    .is_err();
                    assert_eq!(failed, fault != 0);
                    log.borrow_mut().push(u8::from(failed));
                }
            }
        }
    }
    std::io::stdout().write_all(&trace.into_inner()).unwrap();
}
