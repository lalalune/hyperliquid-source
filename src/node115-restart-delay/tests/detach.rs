use node115_restart_delay::{
    completion::{Release, complete},
    detach::detach,
    output::Stage,
    readiness::readable,
};
use std::{
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    task::Waker,
};

#[test]
fn withdraw_before_worker_finishes() {
    let header = AtomicUsize::new(129 + 8);
    let mut slot = None;
    let mut stage = Stage::<(), ()>::Finished(Ok(None));
    assert!(!readable(&header, &mut slot, Waker::noop()));
    assert_eq!(detach(&header, &mut slot, &mut stage), Release::Retained);
    assert!(slot.is_none());
    assert!(matches!(stage, Stage::Finished(_)));
    assert_eq!(complete(&header, &mut slot, &mut stage), Release::Last);
    assert!(matches!(stage, Stage::Consumed));
    assert_eq!(header.load(SeqCst), 2);
}

#[test]
fn worker_finishes_before_withdrawal() {
    let header = AtomicUsize::new(129 + 8);
    let mut slot = None;
    let mut stage = Stage::<(), ()>::Finished(Ok(None));
    assert!(!readable(&header, &mut slot, Waker::noop()));
    assert_eq!(complete(&header, &mut slot, &mut stage), Release::Retained);
    assert!(slot.is_some());
    assert_eq!(detach(&header, &mut slot, &mut stage), Release::Last);
    assert!(slot.is_none());
    assert!(matches!(stage, Stage::Consumed));
    assert_eq!(header.load(SeqCst), 2);
}

#[test]
fn cleanup_cannot_reassign_slot_ownership() {
    struct Output<'a>(&'a AtomicUsize);
    impl Drop for Output<'_> {
        fn drop(&mut self) {
            self.0.fetch_and(!16, SeqCst);
            panic!("output drop");
        }
    }
    let header = AtomicUsize::new(128 + 8 + 2 + 16);
    let mut stage = Stage::<_, ()>::Finished(Ok(Some(Output(&header))));
    let mut slot = Some(Waker::noop().clone());
    assert_eq!(detach(&header, &mut slot, &mut stage), Release::Retained);
    assert!(slot.is_some());
    assert!(matches!(stage, Stage::Consumed));
    assert_eq!(header.load(SeqCst), 66);
}
