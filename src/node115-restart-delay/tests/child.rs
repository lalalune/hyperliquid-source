use node115_restart_delay::{child::Request, timed_receive};
use node115_restart_threshold::RestartStamp;
use std::{
    cell::RefCell,
    fmt,
    future::poll_fn,
    panic::{AssertUnwindSafe, catch_unwind},
    task::{Context, Poll, Waker},
};

type Log = RefCell<Vec<&'static str>>;
struct Mark<'a>(&'a Log, &'static str);
impl Drop for Mark<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push(self.1);
    }
}
impl fmt::Display for Mark<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("join failed")
    }
}

#[test]
fn restart_child_lifetime_and_diagnostic() {
    for text in ["", "a\0λ"] {
        for pending in [0, 1, 3] {
            for mode in [
                "null",
                "value",
                "error",
                "format panic",
                "poll panic",
                "cancel",
            ] {
                let events = Log::default();
                let log = &events;
                let mut s = String::with_capacity(32);
                s.push_str(text);
                let original = s.as_ptr();
                let clock = || {
                    log.borrow_mut().push("clock");
                    RestartStamp {
                        date: 16,
                        second: 0,
                        nanos: 0,
                    }
                };
                let spawn = |req: Request| {
                    assert_eq!(req.text, text);
                    assert_eq!(req.flag, 2);
                    assert_eq!(req.text.capacity(), text.len());
                    assert_ne!(req.text.as_ptr(), original);
                    log.borrow_mut().push("spawn");
                    let handle = Mark(log, "handle");
                    let mut count = 0;
                    poll_fn(move |_| {
                        let _keep = &handle;
                        log.borrow_mut().push("poll");
                        count += 1;
                        if count <= pending || mode == "cancel" {
                            return Poll::Pending;
                        }
                        match mode {
                            "poll panic" => panic!("poll"),
                            "null" => Poll::Ready(Ok(None)),
                            "value" => Poll::Ready(Ok(Some(Mark(log, "value")))),
                            _ => Poll::Ready(Err(Mark(log, "error"))),
                        }
                    })
                };
                let mut future = Box::pin(timed_receive(
                    Request::restart(s),
                    clock,
                    |request| {
                        request.receive(spawn, |args| {
                            assert_eq!(args.to_string(), "async_wait_inner: join failed");
                            log.borrow_mut().push("format");
                            assert_ne!(mode, "format panic");
                            Mark(log, "converted")
                        })
                    },
                    2,
                    false,
                ));
                let mut cx = Context::from_waker(Waker::noop());
                let mut expected = vec![];
                for i in 0..pending {
                    if i == 0 {
                        expected.extend(["clock", "spawn"]);
                    }
                    expected.push("poll");
                    assert!(future.as_mut().poll(&mut cx).is_pending());
                    assert_eq!(*log.borrow(), expected);
                }
                if mode != "cancel" {
                    if pending == 0 {
                        expected.extend(["clock", "spawn"]);
                    }
                    let done = catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(&mut cx)));
                    if mode.ends_with("panic") {
                        assert!(done.is_err());
                    } else {
                        assert!(matches!(done, Ok(Poll::Ready(Some(_)))));
                    }
                    expected.extend(["poll", "handle"]);
                    match mode {
                        "value" => expected.push("value"),
                        "error" => expected.extend(["format", "error", "converted"]),
                        "format panic" => expected.extend(["format", "error"]),
                        _ => {}
                    }
                    if !mode.ends_with("panic") {
                        expected.push("clock");
                    }
                    assert_eq!(*log.borrow(), expected);
                } else if pending > 0 {
                    expected.push("handle");
                }
                drop(future);
                assert_eq!(*log.borrow(), expected);
            }
        }
    }
}
