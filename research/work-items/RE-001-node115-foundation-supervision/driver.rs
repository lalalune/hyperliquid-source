#![allow(dead_code)]
#[path = "../../../src/node115-base/src/scheduled.rs"]
mod scheduled;
#[path = "../../../src/node115-base/src/supervision.rs"]
mod supervision;

fn warn(message: std::fmt::Arguments<'_>) {
    println!("{message}");
}

fn stop(code: i32) {
    std::process::exit(code)
}

fn thread(name: &str, task: Box<dyn FnOnce() + Send>) {
    supervision::spawn_thread(name, task, warn, stop)
}

fn watch(kind: &'static str, name: &str, rx: tokio::sync::oneshot::Receiver<String>) {
    supervision::crasher(kind, name, rx, warn, tokio::time::sleep, stop)
}

pub fn roots() {
    std::hint::black_box(supervision::reporter as *const ());
    std::hint::black_box(thread as *const ());
    std::hint::black_box(watch as *const ());
}
