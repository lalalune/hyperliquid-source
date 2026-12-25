use super::*;
use std::cell::{Cell, RefCell};
use std::sync::atomic::Ordering;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Case {
    Empty,
    Snapshot,
    OpenPanic,
    StepPanic,
}
thread_local! {
    static CASE: Cell<Case> = const { Cell::new(Case::Empty) };
    static EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}

fn note(event: &'static str) {
    EVENTS.with_borrow_mut(|log| log.push(event));
}

pub(super) unsafe fn register_engine(tracking: &mut ManuallyDrop<Track>) -> Storage {
    note("register");
    // SAFETY: only the constructor invokes this mock, once on an owned input.
    let tracking = unsafe { ManuallyDrop::take(tracking) };
    assert!(tracking.is_none());
    if CASE.get() == Case::OpenPanic {
        panic!("registration failed");
    }
    Storage {
        tracking,
        registration: Registration([0; 6]),
    }
}

pub(super) fn startup_step(engine: &mut Engine) -> Option<Snapshot> {
    note("step");
    assert!(engine.storage.tracking.is_none());
    assert_eq!(engine.time, (NonZeroI32::new(0xf6401a).unwrap(), 0, 0));
    assert_eq!(engine.state.height, engine.height.load(Ordering::Relaxed));
    assert!(!engine.first && !engine.daily);
    engine.time.1 = 123;
    match CASE.get() {
        Case::StepPanic => panic!("step failed"),
        Case::Snapshot => Some(Snapshot {
            strings: ["path".into(), "other".into()],
            field: 0,
            height: engine.state.height,
            l1: [0; 32],
            abci: [0; 32],
        }),
        _ => None,
    }
}

pub(super) fn shutdown(_: &mut Exchange) {
    note("box");
}
pub(super) fn unregister(_: &mut Registration) {
    note("unregister");
}
pub(super) fn release_row(_: &mut [u64]) {
    unreachable!()
}
#[unsafe(no_mangle)]
fn flush(_: &mut tracking::Writer) {
    unreachable!()
}

#[test]
fn ownership() {
    for case in [
        Case::Empty,
        Case::Snapshot,
        Case::OpenPanic,
        Case::StepPanic,
    ] {
        CASE.set(case);
        let height = Arc::new(AtomicU64::new(817));
        let weak = Arc::downgrade(&height);
        let input = Input {
            tracking: ManuallyDrop::new(None),
            state: Box::new(Exchange {
                prefix: [0; 5],
                height: 817,
                before_lists: [0; (0x3ac0 - 0x30) / 8],
                large: vec![],
                small: vec![],
                tail: [0; (0x42c8 - 0x3af0) / 8],
            }),
            height,
            first: false,
            daily: false,
        };
        let result = std::panic::catch_unwind(|| initial(input));
        assert_eq!(
            result.is_err(),
            matches!(case, Case::OpenPanic | Case::StepPanic)
        );
        if let Ok(result) = result {
            assert_eq!(result.time.1, 123);
            assert_eq!(weak.strong_count(), 1);
            EVENTS.with_borrow(|log| assert_eq!(log, &["register", "step"]));
            drop(result);
        }
        assert_eq!(weak.strong_count(), 0);
        let log = EVENTS.take();
        if case == Case::OpenPanic {
            assert_eq!(log, ["register", "box"]);
        } else {
            assert_eq!(log, ["register", "step", "box", "unregister"]);
        }
    }
}
