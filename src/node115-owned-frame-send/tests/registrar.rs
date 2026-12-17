use node115_owned_frame_send::TimerRecord;
use std::cell::{Cell, RefCell};
use std::sync::{Arc, Mutex};
use std::task::{RawWaker, RawWakerVTable, Waker};

thread_local! {
    static LOG: Cell<u32> = const { Cell::new(0) };
    static DURING: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}
fn emit(event: u32) {
    LOG.set(LOG.get() * 10 + event);
}
fn raw(p: *const ()) -> RawWaker {
    RawWaker::new(
        p,
        &RawWakerVTable::new(
            |p| {
                emit(1);
                let hook = DURING.take();
                if let Some(f) = hook {
                    f()
                }
                raw(p)
            },
            |p| emit(if p.is_null() { 2 } else { 3 }),
            |_| emit(4),
            |_| emit(5),
        ),
    )
}
fn probe(old: bool) -> Waker {
    // Only discriminate null from non-null. No owned data or dereference,
    // callbacks use thread-local traces even if invoked on another thread.
    unsafe {
        Waker::from_raw(raw(if old {
            std::ptr::null()
        } else {
            std::ptr::dangling()
        }))
    }
}
#[test]
fn register_during_fire() {
    for state in 0..4 {
        for old in [false, true] {
            for mode in 0..4 {
                let timer = Arc::new(Mutex::new(TimerRecord::new(7, old.then(|| probe(true)))));
                timer.lock().unwrap().wake_state = state;
                let t = timer.clone();
                DURING.replace(Some(Box::new(move || {
                    std::thread::spawn(move || {
                        let other = Waker::noop();
                        TimerRecord::register(&t, other);
                        let mut g = t.lock().unwrap();
                        assert_eq!(g.wake_state, 1);
                        if mode & 1 != 0 {
                            assert!(g.fire().is_none());
                        }
                    })
                    .join()
                    .unwrap();
                    if mode & 2 != 0 {
                        panic!("clone failed")
                    }
                })));
                let w = probe(false);
                LOG.set(0);
                let failed =
                    std::panic::catch_unwind(|| TimerRecord::register(&timer, &w)).is_err();
                DURING.take();
                let t = timer.lock().unwrap();
                let slot = t
                    .waker
                    .as_ref()
                    .map_or(0, |x| if x.will_wake(&w) { 2 } else { 1 });
                println!(
                    "regrow {state} {} {mode} {} {} {slot} {} {}",
                    old as u8,
                    failed as u8,
                    t.wake_state,
                    t.state,
                    LOG.get()
                );
                assert_eq!(failed, state == 0 && mode >= 2);
                if state == 0 {
                    assert_eq!(t.wake_state, 0);
                }
            }
        }
    }
}
