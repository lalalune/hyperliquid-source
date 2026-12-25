//! Entry of the node program: build the main future on the stack and hand it to the runtime.
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Stand-in for an awaited part of the main body with `N` words of state.
struct Part<const N: usize>([u64; N]);
impl<const N: usize> Future for Part<N> {
    type Output = u64;
    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u64> {
        self.0[0] += 1;
        if black_box(self.0[0]) > 3 { Poll::Ready(self.0[1]) } else { Poll::Pending }
    }
}

/// Stand-in for the async main body: locals of 0x21a bytes live in every state, then the largest awaited part.
async fn body() {
    let mut config = black_box([0u64; 67]);
    let mut port = black_box(1u16);
    config[1] += Part::<4>(black_box([1; 4])).await;
    port += black_box(1);
    black_box((&mut config, &mut port));
    config[2] += Part::<{ (0x2c40 - 0x220) / 8 }>(black_box([1; (0x2c40 - 0x220) / 8])).await;
    black_box((&mut config, &mut port));
}



/// Stand-in for the runtime start and `block_on` (0x2ae1690).
#[inline(never)]
fn block_on(f: impl Future<Output = ()>) {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    while f.as_mut().poll(&mut cx).is_pending() {}
}

#[inline(never)]
pub fn node_main() {
    block_on(body());
}
