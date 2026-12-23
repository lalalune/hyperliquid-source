use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

struct Inner(Vec<u8>, u64);

impl Future for Inner {
    type Output = u64;
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        let this = self.get_mut();
        if this.0.len() as u64 > this.1 {
            Poll::Ready(this.1)
        } else {
            this.0.push(1);
            std::hint::black_box(&mut *cx).waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// Newtype future whose poll only projects the pin to its one field and polls it.
struct Outer(Inner);

impl Future for Outer {
    type Output = u64;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        unsafe { self.map_unchecked_mut(|s| &mut s.0) }.poll(cx)
    }
}

pub fn boxed(v: Vec<u8>, n: u64) -> Pin<Box<dyn Future<Output = u64>>> {
    Box::pin(Outer(Inner(v, n)))
}

fn main() {
    let v: Vec<u8> = std::env::args().flat_map(|a| a.into_bytes()).collect();
    let n = v.len() as u64;
    let mut f = std::hint::black_box(boxed(v, n));
    let w = std::task::Waker::noop();
    let _ = f.as_mut().poll(&mut Context::from_waker(w));
}
