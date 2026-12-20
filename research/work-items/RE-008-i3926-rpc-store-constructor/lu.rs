use super::Job;
use std::sync::Once;

static INITIALIZE_TASK_OBSERVERS_ONCE: Once = Once::new();

#[cfg(not(test))]
extern "Rust" {
    fn launch_impl(name: &str, kind: u32, job: Job);
    fn init_hook();
}

#[cfg(test)]
use super::checks::{init_hook, launch_impl};

#[inline(never)]
pub fn launch(name: &str, kind: u32, job: Job) {
    unsafe { launch_impl(name, kind, job) }
}

pub fn spawn(name: &str, job: Job) {
    INITIALIZE_TASK_OBSERVERS_ONCE.call_once(|| unsafe { init_hook() });
    launch(name, 1, job)
}
