#![allow(dead_code)]
#[path = "../../../../src/node115-restart-delay/src/child.rs"]
mod child;
#[path = "../../../../src/node115-restart-delay/src/completion.rs"]
mod completion;
#[path = "../../../../src/node115-restart-delay/src/output.rs"]
mod output;
use output::Stage;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Wake, Waker},
};
struct Callback {
    state: AtomicUsize,
    seen: AtomicUsize,
    mode: usize,
}
impl Wake for Callback {
    fn wake(self: Arc<Self>) {
        unreachable!()
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.seen.store(self.state.load(SeqCst), SeqCst);
        match self.mode {
            2 => {
                self.state.fetch_and(!8, SeqCst);
            }
            3 => panic!("wake"),
            _ => (),
        }
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for count in [0, 1, 2, 3, usize::MAX >> 6] {
        for flags in 0..64 {
            let start = (count << 6) | flags;
            for mode in 0..4 {
                let c = Arc::new(Callback {
                    state: AtomicUsize::new(start),
                    seen: AtomicUsize::new(0),
                    mode,
                });
                let mut slot = (mode != 0).then(|| Waker::from(c.clone()));
                let mut stage = Stage::<(), ()>::Finished(Ok(None));
                let result = catch_unwind(AssertUnwindSafe(|| {
                    completion::complete(&c.state, &mut slot, &mut stage)
                }));
                let code = match result {
                    Ok(completion::Release::Last) => 1,
                    Ok(_) => 0,
                    Err(_) => 2,
                };
                println!(
                    "{start} {mode} {code} {} {} {} {}",
                    c.state.load(SeqCst),
                    c.seen.load(SeqCst),
                    slot.is_some() as u8,
                    matches!(stage, Stage::Consumed) as u8
                );
            }
        }
    }
}
