//! Compile-only exchange lifetime probe. Metadata, dial context and frame contents are stand-ins.
use net_utils::tcp::asynchronous::Stream;
use std::{future::Future, hint::black_box, net::SocketAddr};
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
async fn read(stream: &mut Stream, desc: &str, limit: u64, _x: [u64; 3]) {
    #[cfg(feature = "wider")]
    let flag = black_box([0u8; 17]);
    #[cfg(not(feature = "wider"))]
    let flag = black_box([0u8; 9]);
    let _ = stream.read_bytes(false, desc, limit, |_| ()).await;
    black_box(flag);
}
use std::{
    pin::Pin,
    task::{Context, Poll},
};
#[repr(C)]
struct Tracked<F, const N: usize>(F, [u64; N]);
impl<F: Future, const N: usize> Future for Tracked<F, N> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // SAFETY: Tracked never moves its first field once pinned.
        unsafe { self.map_unchecked_mut(|s| &mut s.0) }.poll(cx)
    }
}
async fn dial(address: SocketAddr, _buf: [u64; 23]) -> Stream {
    let status = black_box(Box::new(()) as Box<dyn Send>);
    let stream = Stream::connect(address).await;
    black_box(&status);
    stream.unwrap()
}
async fn connect(desc: &String) -> Stream {
    black_box(desc);
    dial(black_box(([0, 0, 0, 0], 0).into()), [0; 23]).await
}
async fn exchange(meta: &[u64; 6], _x: [u64; 4]) {
    let mut stream = {
        let ctx = black_box([0u64; 5]);
        let desc = format!("{}", meta[0]);
        let stream = connect(&desc).await;
        black_box(ctx);
        stream
    };
    async {
        let frame = black_box(vec![meta[0] as u8]);
        Tracked(stream.write_frame(&frame, None), [0; 2])
            .await
            .unwrap();
    }
    .await;
    read(&mut stream, &format!("{}", meta[1]), meta[2], [0; 3]).await;
}
fn keep<F: Future>(_: F) {
    black_box(std::ptr::drop_in_place::<F> as *const ());
    black_box(F::poll as *const ());
    black_box(std::mem::size_of::<F>());
}
async fn inner<F: Future>(meta: [u64; 6], work: F, lo: u64, hi: u64, flag: bool) {
    black_box((meta, hi));
    let _ = tokio::time::timeout(std::time::Duration::from_secs(lo), work).await;
    black_box(flag);
}
async fn middle<F: Future>(meta: [u64; 2], work: F, rest: [u64; 1]) {
    inner([0; 6], work, meta[0], rest[0], false).await;
}
async fn outer(prefix: [u64; 7]) {
    middle([0; 2], exchange(&[0; 6], [0; 4]), [prefix[0]]).await;
}
fn main() {
    keep(request([0; 6]));
    keep(gossip([0; 2]));
    keep(exchange(&[0; 6], [0; 4]));
    keep(inner([0; 6], exchange(&[0; 6], [0; 4]), 0, 0, false));
    keep(middle([0; 2], exchange(&[0; 6], [0; 4]), [0; 1]));
    keep(outer([0; 7]));
}
async fn request(meta: [u64; 6]) {
    outer([meta[0]; 7]).await;
}
async fn gossip(meta: [u64; 2]) {
    Tracked(request([meta[0]; 6]), [0; 1]).await;
}
