//! Link-time stand-ins for callees outside the compared poll. Bodies are
//! placeholders; only their call boundary matters for the comparison.
use std::task::{Context, Poll};
use std::time::Duration;

pub struct Counter {
    pub bytes: u64,
    pub since: u64,
}
#[inline(never)]
pub fn rate(c: &Counter) -> f64 {
    c.bytes as f64 / c.since as f64
}
#[inline(never)]
pub fn emit<T>(w: &mut [u64; 22], stamp: &[u32; 3], rows: &[T]) {
    std::hint::black_box((w, stamp, rows.len()));
}
#[inline(never)]
pub fn now() -> [u32; 3] {
    std::hint::black_box([1, 2, 3])
}
#[inline(never)]
pub fn close(s: &mut [u64; 22]) {
    std::hint::black_box(s);
}
#[inline(never)]
pub fn state() -> [u64; 22] {
    std::hint::black_box([0; 22])
}
#[inline(never)]
pub fn keep<T: ?Sized>(f: Box<T>) {
    std::hint::black_box(Box::into_raw(f));
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn start(interval: Duration) -> [u64; 14] {
    std::hint::black_box([interval.as_secs(); 14])
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn drive(task: &mut [u64; 14], cx: &mut Context<'_>) -> Poll<()> {
    std::hint::black_box((task, cx));
    Poll::Pending
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn cancel(slot: &mut [u64; 12]) {
    std::hint::black_box(slot);
}
#[inline(never)]
pub fn sample(c: &Counter) -> Option<(u64, u64, u64)> {
    std::hint::black_box(Some((c.bytes, c.since, 1)))
}
