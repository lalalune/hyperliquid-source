// Compile-only layout experiment. The inner future is intentionally local.
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

struct PendingBytes {
    bytes: Vec<u8>,
    low: usize,
    high: usize,
}

impl Future for PendingBytes {
    type Output = usize;

    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
        let state = self.get_mut();
        if state.low < state.high && state.low < state.bytes.len() {
            state.low += 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(state.low)
        }
    }
}

struct Forward(PendingBytes);

impl Future for Forward {
    type Output = usize;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
        Pin::new(&mut self.get_mut().0).poll(cx)
    }
}

const _: () = assert!(size_of::<Forward>() == 40 && align_of::<Forward>() == 8);

#[cfg(not(no_inner_table))]
#[unsafe(no_mangle)]
pub fn inner_instance(bytes: Vec<u8>, low: usize, high: usize) -> Pin<Box<dyn Future<Output = usize>>> {
    Box::pin(PendingBytes { bytes, low, high })
}

#[unsafe(no_mangle)]
pub fn as_future(bytes: Vec<u8>, low: usize, high: usize) -> Pin<Box<dyn Future<Output = usize>>> {
    Box::pin(Forward(PendingBytes { bytes, low, high }))
}
