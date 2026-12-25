use node115_restart_delay::{completion::Release, detach::detach, output::Stage};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Wake, Waker},
};
struct Probe(bool, Arc<AtomicUsize>, Arc<AtomicUsize>);
impl Wake for Probe {
    fn wake(self: Arc<Self>) {}
}
impl Drop for Probe {
    fn drop(&mut self) {
        self.2.store(self.1.load(SeqCst), SeqCst);
        if self.0 {
            panic!("disposal");
        }
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for count in [0, 1, 2, 3, usize::MAX >> 6] {
        for flags in 0..64 {
            for mode in 0..6 {
                let old = count * 64 + flags;
                let h = Arc::new(AtomicUsize::new(old));
                let out = Arc::new(AtomicUsize::new(usize::MAX));
                let wake = Arc::new(AtomicUsize::new(usize::MAX));
                let mut stage = Stage::<_, ()>::Finished(Ok(Some(Probe(
                    mode % 2 == 1,
                    h.clone(),
                    out.clone(),
                ))));
                let mut slot = (mode >= 2)
                    .then(|| Waker::from(Arc::new(Probe(mode >= 4, h.clone(), wake.clone()))));
                let result = catch_unwind(AssertUnwindSafe(|| detach(&h, &mut slot, &mut stage)));
                let code = match result {
                    Ok(Release::Retained) => 0,
                    Ok(Release::Last) => 1,
                    Err(_) => 2,
                };
                println!(
                    "{old} {mode} {code} {} {} {} {} {}",
                    h.load(SeqCst),
                    slot.is_some() as u8,
                    matches!(stage, Stage::Consumed) as u8,
                    out.load(SeqCst),
                    wake.load(SeqCst)
                );
                // Unreleased probes may panic. Do not run unrelated destructors.
                std::mem::forget((stage, slot));
            }
        }
    }
}
