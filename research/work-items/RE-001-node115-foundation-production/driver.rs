#![allow(dead_code)]
#[path = "../../../src/node115-base/src/scheduled.rs"]
mod scheduled;
mod production {
    include!(concat!(env!("PRODUCTION_DIR"), "/production.rs"));
    pub fn cancel(task: crate::scheduled::Task, f: fn()) {
        f();
        drop(task)
    }
}
#[inline(never)]
pub fn first(arg: u8) {
    std::hint::black_box(arg);
}
#[inline(never)]
pub fn run() {
    std::hint::black_box(());
}
#[inline(always)]
fn launch(name: &str, flag: bool, task: scheduled::Task) {
    static INIT: std::sync::Once = std::sync::Once::new();
    scheduled::launch(&INIT, name, flag, task, tokio::time::sleep, handoff)
}
#[inline(never)]
fn handoff(name: &str, trace: bool, task: scheduled::Task) {
    drop(std::hint::black_box((name, trace, task)));
}
pub fn start(arg: u8) {
    production::start(arg, first, run, tokio::time::sleep, launch)
}
pub fn more(name: &str) {
    production::named(name, production::periodic(run, tokio::time::sleep), launch);
}
pub fn roots() {
    std::hint::black_box(production::cancel as *const ());
    std::hint::black_box(more as *const ());
    std::hint::black_box(start as *const ());
}
