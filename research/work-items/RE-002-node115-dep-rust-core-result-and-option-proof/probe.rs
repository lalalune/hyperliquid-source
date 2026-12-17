// Capture source first so the Option niche is the source reference.
use std::sync::Once;

pub fn copy(once: &Once, src: &[u8; 32], dst: &mut [u8; 32]) {
    once.call_once_force(move |_| {
        let from = src;
        *dst = *from;
    });
}

pub fn spawn(f: fn()) -> std::thread::JoinHandle<()> {
    std::thread::spawn(f)
}
