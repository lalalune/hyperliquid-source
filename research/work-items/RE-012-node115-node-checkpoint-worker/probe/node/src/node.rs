//! The node #115 startup checkpoint worker at 0x4d98f80.
use std::{hint::black_box, thread};

/// Compresses the local checkpoint and moves the archive to its destination.
#[inline(never)]
pub fn spawn_checkpoint_upload(dst: String, src: &'static str) {
    thread::spawn(move || {
        let zipped = base::fu::zip(src)
            .unwrap();
        base::aws::upload(&zipped, &dst).unwrap();
        base::command::command();
    });
}

/// A second thread keeps the standard library's spawn code shared.
#[inline(never)]
pub fn other_thread(value: u64) {
    thread::spawn(move || {
        black_box(value);
    });
}
