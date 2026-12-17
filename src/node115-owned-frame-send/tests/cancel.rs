use node115_owned_frame_send::*;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicUsize, Ordering::SeqCst},
};
use std::task::Wake;

struct Probe(Weak<Mutex<TimerDriver>>, Arc<AtomicUsize>);
impl Wake for Probe {
    fn wake(self: Arc<Self>) {
        panic!("unexpected timer wake")
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        let driver = self.0.upgrade().unwrap();
        let locked = driver.try_lock().is_err();
        self.1.fetch_add(if locked { 1 } else { 10 }, SeqCst);
    }
}

#[test]
fn cancel_chunk() {
    for pending in [false, true] {
        for busy in [0, 1, 2, 3] {
            for armed in [false, true] {
                let driver = Arc::new(Mutex::new(TimerDriver {
                    queue: TimerQueue::new(63),
                    cached_tick: 65,
                }));
                let drops = Arc::new(AtomicUsize::new(0));
                let spy =
                    armed.then(|| Arc::new(Probe(Arc::downgrade(&driver), drops.clone())).into());
                if pending {
                    arm_timer(&driver, TimerRecord::new(65, None), 65, false, &|| panic!());
                }
                let mut entry = TimerRecord::new(65, spy);
                entry.result = 7;
                entry.wake_state = busy;
                let id = entry.track();
                arm_timer(&driver, entry, 65, false, &|| panic!());
                if pending {
                    driver.lock().unwrap().queue.poll_due(65).unwrap().unwrap();
                }
                let done = cancel_timer(&driver, &id).unwrap();
                let observed = drops.load(SeqCst);
                println!(
                    "cancelrow {} {busy} {} {} {} {} {} {} {observed}",
                    pending as u8,
                    armed as u8,
                    done.registered,
                    done.state,
                    done.result,
                    done.wake_state,
                    done.waker.is_some() as u8
                );
                assert_eq!(observed, usize::from(armed && busy == 0));
                assert!(cancel_timer(&driver, &id).is_err());
                assert_eq!(driver.lock().unwrap().cached_tick, 65);
                let mut out = vec![];
                process_timers(&driver, 100, &mut out).unwrap();
                assert!(out.is_empty());
                drop(done);
                assert_eq!(
                    drops.load(SeqCst),
                    if !armed {
                        0
                    } else if busy == 0 {
                        1
                    } else {
                        10
                    }
                );
            }
        }
    }
}
