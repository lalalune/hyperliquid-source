//! The thread that checks the lines of one file every minute.
include!("alloc.rs");
use parking_lot::Mutex;
use std::{sync::Arc, thread, time::Duration};
use up::*;
pub mod watch {
    use super::*;
    #[inline(never)]
    pub fn watch(path: Arc<Mutex<String>>) {
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(60));
            let path = path.lock().clone();
            base::check_lines(&path);
        });
    }
}
#[unsafe(no_mangle)]
pub fn entry() {
    use std::hint::black_box as b;
    b(base::joined as fn(_) -> _);
    b(base::trims as fn(_, _) -> _);
    b(base::two as fn(_, _) -> _);
    b(watch::watch as fn(_));
    b(user as fn(_) -> _);
    b(user2 as fn(_));
    b(other_forever as fn(_));
}
