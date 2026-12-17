// MIT. Node #115 write-forwarder cancellation model. Compile only.
// The two opaque fields model storage and potentially unwinding drops.
// No assumptions about the exchange protocol or payload representation.
#![forbid(unsafe_code)]
use bytes::Bytes;
use std::{
    future::Future,
    hint::black_box,
    pin::Pin,
    task::{Context, Poll},
};
struct JsonValue([u64; 9]);
impl Drop for JsonValue {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
        black_box(&self.0);
    }
}
struct Exchange([u64; 102]);
impl Drop for Exchange {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
        black_box(&self.0);
    }
}
impl Future for Exchange {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        black_box(Poll::Pending)
    }
}
pub struct Forwarder(u64);
impl Forwarder {
    pub fn send_raw_transaction(bytes: Bytes, server: &Self) -> impl Future<Output = ()> + '_ {
        async move {
            // A pre-move exit retains the compiler-generated capture drop flag.
            // Its condition is a codegen control, not a recovered rejection policy.
            if black_box(false) {
                return;
            }
            let bytes = bytes;
            let payload = JsonValue(black_box([0; 9]));
            black_box((&payload, server.0, &bytes));
            Exchange(black_box([0; 102])).await;
        }
    }
}
pub fn serve(server: &Forwarder, bytes: Bytes) -> Pin<Box<dyn Future<Output = ()> + '_>> {
    Box::pin(Forwarder::send_raw_transaction(bytes, server))
}
fn main() {
    drop(black_box(serve(&Forwarder(0), black_box(Bytes::new()))));
}
