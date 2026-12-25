//! MIT. RE-002 #11389: layout-equivalent coroutine drop_in_place for node #115 0x2aac2a0 (64 B, h2::client::Connection drop).
#![allow(dead_code, private_interfaces)]
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::task::{Context, Poll};

#[inline(never)] fn touch_unwind(p: *mut u8) { black_box(p); if black_box(false) { panic!("u"); } }

#[repr(C)] struct DropV0([u64; 0xf20 / 8]);
impl Drop for DropV0 { #[inline(never)] fn drop(&mut self) { touch_unwind(self as *mut _ as *mut u8); } }

#[repr(C)] struct InnerFut([u8; 0x1eb1 - 0xf20]);
impl Drop for InnerFut { #[inline(never)] fn drop(&mut self) { touch_unwind(self as *mut _ as *mut u8); } }
impl Future for InnerFut {
    type Output = ();
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        black_box(self.0[0]);
        Poll::Pending
    }
}

#[inline(never)] fn make_inner(a: DropV0) -> InnerFut {
    black_box(a);
    InnerFut([0u8; 0x1eb1 - 0xf20])
}

async fn conn_fut_exact(a: DropV0) {
    let f = make_inner(a);
    if black_box(true) { f.await; }
}

fn check_fut<F: Future>(f: F) {
    black_box(core::ptr::drop_in_place::<F> as *const ());
    black_box(f);
}

fn main() {
    check_fut(conn_fut_exact(DropV0([0; 0xf20 / 8])));
}
