// Independently authored MIT probe for node #115 base/src/lu.rs:215:36.
// Built only to compare compiler output; the probe binary is never executed.
use std::future::Future;
use std::pin::Pin;
use std::sync::Once;
use std::task::{Context, Poll};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

static INIT: Once = Once::new();

#[inline(never)]
pub fn init_hook() {
    std::hint::black_box(0u8);
}

// Stand-in for the shared worker at 0x15d6730: (name ptr, name len, 1, data, vtable).
#[inline(never)]
pub fn spawn_inner(name: &str, kind: u32, fut: Pin<Box<dyn Future<Output = ()> + Send>>) {
    let _ = std::hint::black_box((name, kind, fut));
}

// Reconstructed shape of the 224-byte generic instances.
#[inline(never)]
pub fn spawn<F: Future<Output = ()> + Send + 'static>(name: &str, fut: F) {
    let fut: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(fut);
    INIT.call_once(|| init_hook());
    spawn_inner(name, 1, fut)
}

// Opaque futures whose sizes equal the target allocation sizes. Their drop can
// unwind, as an arbitrary async state machine's drop can.
pub struct Fut<const W: usize> {
    pub a: [u64; W],
}

impl<const W: usize> Drop for Fut<W> {
    fn drop(&mut self) {
        assert!(std::hint::black_box(self.a[0]) != 9);
    }
}

impl<const W: usize> Future for Fut<W> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context) -> Poll<()> {
        Poll::Ready(())
    }
}

fn run<const W: usize>(name: &'static str) {
    spawn(std::hint::black_box(name), std::hint::black_box(Fut::<W> { a: [0; W] }));
}

fn main() {
    run::<{ 0xa0 / 8 }>("a");
    run::<{ 0xb0 / 8 }>("b");
    run::<{ 0x280 / 8 }>("c");
    run::<{ 0x9a0 / 8 }>("d");
    run::<{ 0x1ad0 / 8 }>("e");
    let k: u32 = std::hint::black_box(5);
    spawn_inner("z", k, Box::pin(std::hint::black_box(Fut::<20> { a: [1; 20] })));
}
