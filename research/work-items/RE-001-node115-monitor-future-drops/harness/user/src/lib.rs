//! A crate that starts supervised threads, so that the launcher's task is compiled here too.
use std::sync::mpsc::Receiver;

fn drain(rx: Receiver<u64>) {
    while let Ok(x) = rx.recv() {
        std::hint::black_box(x);
    }
}
pub fn start(name: &str, rx: Receiver<u64>) {
    base::thread_spawn_forever(name, move || drain(rx));
}
pub fn roots() {
    std::hint::black_box(start as *const ());
}
