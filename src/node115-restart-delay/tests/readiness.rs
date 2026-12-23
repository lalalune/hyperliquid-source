use node115_restart_delay::{budget::poll_join, output::Stage, readiness::readable};
use std::{
    cell::Cell,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, Wake, Waker},
};

struct FinishOnDrop(Arc<AtomicUsize>);
impl Wake for FinishOnDrop {
    fn wake(self: Arc<Self>) {
        unreachable!()
    }
}
impl Drop for FinishOnDrop {
    fn drop(&mut self) {
        assert_eq!(self.0.fetch_or(2, SeqCst), 0x108);
    }
}

#[test]
fn completion_during_slot_assignment() {
    for initial in [0x108, 0x118] {
        let state = Arc::new(AtomicUsize::new(initial));
        let mut slot = Some(Waker::from(Arc::new(FinishOnDrop(state.clone()))));
        let mut stage = Stage::<_, ()>::Finished(Ok(Some(42)));
        let budget = Cell::new(Some(1));
        let mut cx = Context::from_waker(Waker::noop());
        let output = poll_join(
            &budget,
            &mut cx,
            |_| unreachable!(),
            |w| stage.read(readable(&state, &mut slot, w)),
        );
        assert_eq!(output, Poll::Ready(Ok(Some(42))));
        assert!(slot.is_none());
        assert_eq!(state.load(SeqCst), 0x10a);
        assert_eq!(budget.get(), Some(0));
    }
}

#[test]
fn keep_registered_until_completion() {
    struct Signal;
    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            unreachable!()
        }
    }
    let current = &Waker::from(Arc::new(Signal));
    let state = AtomicUsize::new(8);
    let mut slot = None;
    let mut stage = Stage::<(), _>::Finished(Err(7));
    let budget = Cell::new(Some(1));
    for expected in [Poll::Pending, Poll::Pending, Poll::Ready(Err(7))] {
        if expected.is_ready() {
            state.fetch_or(2, SeqCst);
        }
        let mut cx = Context::from_waker(current);
        let output = poll_join(
            &budget,
            &mut cx,
            |_| unreachable!(),
            |w| stage.read(readable(&state, &mut slot, w)),
        );
        assert_eq!(output, expected);
        assert!(slot.as_ref().unwrap().will_wake(current));
        assert_eq!(budget.get(), Some(u8::from(expected.is_pending())));
    }
}
