//! Static NV stream read deadline probe. The retained metadata and decode callback are stand-ins.
use net_utils::tcp::asynchronous::Stream;
use std::{future::Future, hint::black_box};
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
async fn read(stream: &mut Stream, desc: &str, limit: u64, _x: [u64; 3]) {
    let flag = black_box([0u8; 9]);
    let _ = stream.read_bytes(false, desc, limit, |_| ()).await;
    black_box(flag);
}
fn keep<F: Future>(_: F) {
    black_box(std::ptr::drop_in_place::<F> as *const ());
    black_box(std::mem::size_of::<F>());
}

async fn deadline<F: Future>(work: F, desc: &str, seconds: f64, flag: bool) {
    let start = std::time::Instant::now();
    let _ = tokio::time::timeout(std::time::Duration::from_secs_f64(seconds), work).await;
    black_box((desc, start, seconds, flag));
}
async fn timed<F: Future>(desc: &str, work: F, seconds: f64) {
    deadline(work, desc, seconds, true).await;
}
pub fn inspect(stream: &mut Stream) {
    fn poll<F: Future>(_: F) {
        black_box(F::poll as *const ());
    }
    poll(tokio::time::timeout(
        std::time::Duration::from_secs(20),
        read(stream, "gossip stream msg", 10_000_000, [0; 3]),
    ));
    keep(tokio::time::timeout(
        std::time::Duration::from_secs(20),
        read(stream, "gossip stream msg", 10_000_000, [0; 3]),
    ));
    keep(reader(stream, 0));
    #[cfg(feature = "expose_timed")]
    keep(timed(
        "nv_stream_msg",
        read(stream, "gossip stream msg", 10_000_000, [0; 3]),
        20.,
    ));
}

async fn reader(stream: &mut Stream, context: usize) {
    let saved = black_box(context);
    timed(
        "nv_stream_msg",
        read(stream, "gossip stream msg", 10_000_000, [0; 3]),
        20.,
    )
    .await;
    black_box(saved);
}
