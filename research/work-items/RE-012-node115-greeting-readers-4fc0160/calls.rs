use std::{hint::black_box, num::NonZeroUsize, sync::atomic::AtomicU64, time::Instant};
#[repr(C)]
pub struct Tracking {
    pub samples: [u64; 30],
    pub writer: AtomicU64,
    pub origin: Instant,
}
pub type Label = [u64; 3];
#[inline(never)]
pub fn draw(n: NonZeroUsize) -> bool {
    assert!(black_box(n.get()) != 2);
    black_box(false)
}
#[inline(never)]
pub fn record(t: &Tracking, mut label: Label, d: f64) {
    assert!(black_box(d) >= 0.);
    black_box((t, &mut label));
}
#[inline(never)]
pub fn finish(profile: &[u64; 4], label: &Label, pair: (u64, u64), wait: f64, held: f64) {
    assert!(black_box(wait) >= 0.);
    black_box((profile, label, pair, held));
}

pub fn writer(t: &Tracking) -> u64 {
    t.writer.load(std::sync::atomic::Ordering::Relaxed)
}
