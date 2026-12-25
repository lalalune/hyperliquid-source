use node115_restart_delay::{
    budget::poll_join,
    child::Request,
    completion::{Release, complete},
    output::Stage,
    readiness::readable,
};
use std::{
    cell::Cell,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, Wake, Waker},
};

struct Notify {
    header: Arc<AtomicUsize>,
    calls: AtomicUsize,
    action: u8,
}
impl Wake for Notify {
    fn wake(self: Arc<Self>) {
        unreachable!()
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.calls.fetch_add(1, SeqCst);
        assert_eq!(self.header.load(SeqCst), 0x9a);
        match self.action {
            1 => {
                self.header.fetch_and(!8, SeqCst);
            }
            2 => panic!("wake"),
            _ => (),
        }
    }
}
#[test]
fn worker_to_reader() {
    for action in 0..3 {
        let header = Arc::new(AtomicUsize::new(0x89));
        let signal = Arc::new(Notify {
            header: header.clone(),
            calls: AtomicUsize::new(0),
            action,
        });
        let w = Waker::from(signal.clone());
        let mut slot = None;
        let mut stage = Stage::<_, ()>::Running(Request::restart("hi".into()));
        let b = Cell::new(Some(1));
        let mut cx = Context::from_waker(&w);
        let poll = |s: &mut Stage<usize, ()>, slot: &mut Option<Waker>, cx: &mut Context<'_>| {
            poll_join(
                &b,
                cx,
                |_| unreachable!(),
                |w| s.read(readable(&header, slot, w)),
            )
        };
        assert_eq!(poll(&mut stage, &mut slot, &mut cx), Poll::Pending);
        assert_eq!(b.get(), Some(1));
        stage.run(|r| Some(r.text.len()));
        assert_eq!(complete(&header, &mut slot, &mut stage), Release::Retained);
        assert_eq!(signal.calls.load(SeqCst), 1);
        assert_eq!(header.load(SeqCst), [0x4a, 0x42, 0x5a][action as usize]);
        assert_eq!(slot.is_none(), action == 1);
        if action != 1 {
            assert_eq!(
                poll(&mut stage, &mut slot, &mut cx),
                Poll::Ready(Ok(Some(2)))
            );
            assert_eq!(b.get(), Some(0));
        }
    }
}
#[test]
fn detached_output_unwind_still_releases_last_reference() {
    struct Fail;
    impl Drop for Fail {
        fn drop(&mut self) {
            panic!("drop")
        }
    }
    let mut stage = Stage::<_, ()>::Finished(Ok(Some(Fail)));
    let header = AtomicUsize::new(0x41);
    assert_eq!(complete(&header, &mut None, &mut stage), Release::Last);
    assert_eq!(header.load(SeqCst), 2);
    assert!(matches!(stage, Stage::Consumed));
}
