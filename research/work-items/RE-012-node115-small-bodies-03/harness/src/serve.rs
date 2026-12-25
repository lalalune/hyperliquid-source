//! 0x2a9fee0: cleanup of the future that serves one accepted stream.
//! Only sizes, the spare values of the state byte and an unwinding cleanup of each part are modeled.
use std::{
    future::Future,
    hint::black_box,
    mem::forget,
    pin::Pin,
    task::{Context, Poll},
};

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Phase {
    A,
    B,
    C,
    D,
    E,
}
macro_rules! part {
    ($($name:ident $size:literal;)*) => {$(
        #[repr(C, align(8))]
        pub struct $name(pub [u8; $size - 8], pub Phase);
        impl $name {
            #[inline(never)]
            pub fn new() -> Self {
                $name(black_box([0; $size - 8]), Phase::A)
            }
        }
        impl Drop for $name {
            #[inline(never)]
            fn drop(&mut self) {
                assert!(black_box(&self.0)[2] != 3);
            }
        }
        impl Future for $name {
            type Output = u8;
            fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> {
                if black_box(&self.0)[0] == 0 { Poll::Pending } else { Poll::Ready(self.0[1]) }
            }
        }
    )*};
}
part! { Stream 0xb8; Serve 0xf08; Timed 0xf90; }

/// The serving future with the 24 bytes that configure its limit.
#[repr(C)]
pub struct Bounded(pub Serve, pub [u64; 3]);

#[inline(never)]
fn limit(work: Bounded) -> Timed {
    forget(black_box(work));
    Timed::new()
}
async fn wait(work: Bounded) -> u8 {
    let verbose = black_box(true);
    let r = limit(work).await;
    black_box(&verbose);
    r
}
async fn serve(work: Serve) -> u8 {
    wait(Bounded(work, black_box([5, 0, 1]))).await
}
#[inline(never)]
fn handler(stream: Stream) -> Serve {
    forget(black_box(stream));
    Serve::new()
}
pub async fn accept(stream: Stream, id: u32) {
    let r = serve(handler(stream)).await;
    black_box((r, id));
}
/// The vtable of the boxed future refers to its cleanup function.
pub fn boxed(stream: Stream, id: u32) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(accept(stream, id))
}
