use node115_restart_delay::{budget::poll_join, child::Request, output::Stage};
use std::{
    cell::Cell,
    future::poll_fn,
    panic::{AssertUnwindSafe, catch_unwind},
    task::{Context, Poll, Waker},
};

#[test]
fn restart_resumes_after_deferral() {
    let budget = Cell::new(Some(0));
    let events = Cell::new((0, 0));
    let spawn = |request| {
        let mut stage = Stage::<_, String>::Running(request);
        stage.run(|req| Some(req.text.len()));
        let (b, e) = (&budget, &events);
        poll_fn(move |cx| {
            poll_join(
                b,
                cx,
                |w| {
                    assert!(w.will_wake(Waker::noop()));
                    e.set((e.get().0 + 1, e.get().1))
                },
                |w| {
                    assert!(w.will_wake(Waker::noop()));
                    e.set((e.get().0, e.get().1 + 1));
                    stage.read(e.get().1 == 2)
                },
            )
        })
    };
    let mut f = std::pin::pin!(Request::restart("abc".into()).receive(spawn, |_| unreachable!()));
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(f.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(events.get(), (1, 0));
    budget.set(Some(1));
    assert_eq!(f.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(budget.get(), Some(1));
    assert_eq!(f.as_mut().poll(&mut cx), Poll::Ready(Some(3)));
    assert_eq!(budget.get(), Some(0));
    assert_eq!(events.get(), (1, 2));
}

#[test]
fn nested_charges_and_unwind() {
    for saved in [None, Some(1), Some(255)] {
        for exit in 0..3 {
            let b = Cell::new(saved);
            let mut cx = Context::from_waker(Waker::noop());
            let result = catch_unwind(AssertUnwindSafe(|| {
                poll_join::<(), _>(
                    &b,
                    &mut cx,
                    |_| unreachable!(),
                    |_| {
                        b.set(Some(17));
                        match exit {
                            0 => Poll::Pending,
                            1 => Poll::Ready(Err(1)),
                            _ => panic!("reader"),
                        }
                    },
                )
            }));
            assert_eq!(result.is_err(), exit == 2);
            assert_eq!(
                b.get(),
                if exit == 1 || saved.is_none() {
                    Some(17)
                } else {
                    saved
                }
            );
        }
    }
}
