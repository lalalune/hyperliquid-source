use node115_peer_queue::{
    attempt::Attempt,
    connect::registration::{
        completion::pending::ConnectStep,
        deadline::{receive::SuspendedRead, Step},
        Socket,
    },
};
use std::{cell::RefCell, io::Write, task::Poll, time::Duration};

struct Buffer<'a>(Vec<u8>, &'a RefCell<Vec<u8>>);
impl AsRef<[u8]> for Buffer<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl Drop for Buffer<'_> {
    fn drop(&mut self) {
        if self.0.capacity() != 0 {
            self.1.borrow_mut().push(b'F')
        }
    }
}

fn main() {
    let trace = RefCell::new(Vec::new());
    for mode in [0, 1, 2, 255] {
        for (capacity, len) in [(0, 0), (9, 0), (9, 3), (1000, 1000)] {
            for resume in [false, true] {
                for route in 0..3 {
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
                    trace.borrow_mut().extend(wire);
                    let mut v = Vec::with_capacity(capacity);
                    v.resize(len, 0xa5);
                    let (rx, v) = if resume {
                        let read = SuspendedRead::Body((), (), v);
                        let saved = rx
                            .suspend(&a, read, |_| Poll::Pending, |_| panic!())
                            .unwrap();
                        for (_, tag) in saved.saved_tags() {
                            trace.borrow_mut().push(tag)
                        }
                        let (rx, SuspendedRead::Body(_, _, v), _) = saved.resume() else {
                            panic!()
                        };
                        (rx, v)
                    } else {
                        (rx, v)
                    };
                    let ptr = v.as_ptr();
                    let frame = if route == 0 {
                        Err(23u8)
                    } else {
                        Ok(Buffer(v, &trace))
                    };
                    let (socket, result) = rx.finish(
                        frame,
                        |bytes, limit, flag, label| {
                            assert_eq!(ptr, bytes.as_ptr());
                            let mut out = trace.borrow_mut();
                            out.extend(limit.to_le_bytes());
                            out.push(flag);
                            out.extend(label.as_bytes());
                            out.extend(bytes);
                            if route == 1 {
                                Err([42u8; 32])
                            } else {
                                Ok([57u8; 160])
                            }
                        },
                        |error| {
                            trace.borrow_mut().extend(error);
                            81
                        },
                    );
                    let mut out = trace.borrow_mut();
                    match result {
                        Ok(value) => out.extend(value),
                        Err(e) => out.push(e),
                    }
                    assert_eq!(socket.words, [11, 22, 33]);
                    out.push(socket.fd as u8);
                }
            }
        }
    }
    std::io::stdout().write_all(&trace.into_inner()).unwrap();
}
