use node115_restart_delay::{child::Request, output::Stage};
use std::{
    cell::Cell,
    future::poll_fn,
    panic::{AssertUnwindSafe, catch_unwind},
    task::{Context, Poll, Waker},
};

#[test]
fn worker_to_restart() {
    for text in ["", "a\0λ"] {
        for result in [Ok(None), Ok(Some(usize::MAX)), Err("stopped")] {
            let calls = Cell::new(0);
            let spawn = |req| {
                let mut slot = Stage::Running(req);
                let count = &calls;
                poll_fn(move |_| {
                    count.set(count.get() + 1);
                    if count.get() == 1 {
                        return slot.read(false);
                    }
                    if count.get() == 2 {
                        match result {
                            Ok(value) => slot.run(|request| {
                                assert_eq!(request.text, text);
                                assert_eq!(request.flag, 2);
                                value
                            }),
                            Err(e) => slot = Stage::Finished(Err(e)),
                        }
                        return slot.read(false);
                    }
                    let value = slot.read(true);
                    assert!(matches!(slot, Stage::Consumed));
                    value
                })
            };
            let mut child = std::pin::pin!(Request::restart(text.into()).receive(spawn, |msg| {
                assert_eq!(msg.to_string(), "async_wait_inner: stopped");
                7
            }));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..2 {
                assert_eq!(child.as_mut().poll(&mut cx), Poll::Pending);
            }
            assert_eq!(
                child.as_mut().poll(&mut cx),
                Poll::Ready(result.unwrap_or(Some(7)))
            );
            assert_eq!(calls.get(), 3);
        }
    }
}

#[test]
fn move_once_and_invalid_reads() {
    struct Token<'a>(&'a Cell<u8>);
    impl Drop for Token<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1)
        }
    }
    for error in [false, true] {
        let drops = Cell::new(0);
        let t = Token(&drops);
        let mut slot = Stage::Finished(if error { Err(t) } else { Ok(Some(t)) });
        assert!(slot.read(false).is_pending());
        let value = slot.read(true);
        assert!(value.is_ready());
        assert!(slot.read(false).is_pending());
        assert!(catch_unwind(AssertUnwindSafe(|| slot.read(true))).is_err());
        assert_eq!(drops.get(), 0);
        drop(value);
        assert_eq!(drops.get(), 1);
    }
    let mut slot: Stage<(), ()> = Stage::Running(Request::restart(String::new()));
    assert!(catch_unwind(AssertUnwindSafe(|| slot.read(true))).is_err());
    assert!(matches!(slot, Stage::Consumed));
}
