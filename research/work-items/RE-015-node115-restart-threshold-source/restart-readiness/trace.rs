#[path = "../../../../src/node115-restart-delay/src/readiness.rs"]
mod readiness;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Wake, Waker},
};
struct Signal;
impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        unreachable!()
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let current = Waker::from(Arc::new(Signal));
    let different = Waker::from(Arc::new(Signal));
    for low in 0..=255 {
        for kind in 0..4 {
            let header = AtomicUsize::new(0xa012_ffff_0000_0000 | low);
            let mut slot = match kind {
                0 => None,
                1 => Some(current.clone()),
                2 => Some(different.clone()),
                _ => Some(Waker::noop().clone()),
            };
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                readiness::readable(&header, &mut slot, &current)
            }))
            .map_or(2, u8::from);
            let stored = match slot.as_ref() {
                None => 0,
                Some(w) if w.will_wake(&current) => 1,
                Some(w) if w.will_wake(&different) => 2,
                _ => 3,
            };
            println!("{low} {kind} {outcome} {} {stored}", header.load(SeqCst));
        }
    }
}
