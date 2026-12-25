//! One accepted connection: read the greeting under a time limit, then serve the peer under a time limit.
use crate::parts::{Bulk, Flag, Lead, Work, make};
use base::{Book, Gossip, Log, Peers, Status};
use std::future::Future;
use std::hint::black_box;
use std::sync::Arc;

pub type Stream = Bulk<10, 0, Lead>;
pub type Request = Bulk<6, 1, Flag>;
pub struct Handles(Part3, bool);
type Part3 = (Arc<Status>, Arc<Peers>, Arc<Book>);
pub struct Server<S> {
    book: Arc<Book>,
    status: Arc<S>,
    handles: Handles,
    log: Arc<Log>,
    request: Request,
}
/// What the greeting says; the role of the connection sets the types.
pub struct Hello<A, B, C, D> {
    a: A,
    b: B,
    c: C,
    d: D,
}
type Read<const R: u8, H> = Work<{ 0xf00 / 8 - 9 }, R, H, u64>;
type TimedRead<const R: u8, H> = Work<{ 0xf88 / 8 - 9 }, R, Option<H>, u64>;
type Serve<const R: u8> = Work<{ 0xf10 / 8 - 9 }, R, (), u64>;
type TimedServe<const R: u8> = Work<{ 0xf80 / 8 - 9 }, R, Option<()>, u64>;
/// A time limit and what happens when it ends. The number of actions gives it a smaller niche than a future's state.
#[derive(Clone, Copy)]
pub struct Limit(u64, u32, Action);
#[derive(Clone, Copy)]
pub enum Action {
    Close,
    Warn,
    Log,
    Retry,
    Ban,
    Slow,
    Skip,
    Count,
    Sample,
    Wait,
}

/// Plain settings that travel with the awaited work. Their size fixes the offsets of the futures beside them.
trait Setting: Copy {
    const VALUE: Self;
}
impl<const N: usize> Setting for [u64; N] {
    const VALUE: Self = [1; N];
}
async fn timed<F, T: Future<Output = Option<O>>, O, X: Setting>(
    work: F,
    more: X,
    size: u32,
    version: u32,
    retries: u8,
) -> Option<O> {
    black_box(());
    make::<_, T>((work, more, size, version, retries)).await
}
async fn limited<F, T: Future<Output = Option<O>>, O, X: Setting>(
    limit: Limit,
    work: F,
    _id: u64,
) -> Option<O> {
    timed::<F, T, O, X>(work, X::VALUE, limit.1, 3, 4).await
}
async fn greet<const R: u8, H>(stream: Stream, limit: Limit, size: u32, version: u32) -> Option<H> {
    limited::<Read<R, H>, TimedRead<R, H>, _, [u64; 4]>(limit, make((stream, size, version)), 1)
        .await
}
pub fn accept<const R: u8, S, A, B, C, D>(
    server: Server<S>,
    stream: Stream,
    log: Arc<Log>,
    peers: Arc<Peers>,
    ip: u32,
    trusted: bool,
) -> impl Future<Output = ()> {
    async move {
        black_box(&server);
        let Some(Hello { a, b, c, d }) =
            greet::<0, Hello<A, B, C, D>>(stream, Limit(5, 0, Action::Close), 4096, 1).await
        else {
            return;
        };
        black_box((&log, &peers));
        if black_box(ip) == 0 && !trusted {
            return;
        }
        let kept = server.log.clone();
        limited::<Serve<R>, TimedServe<R>, _, [u64; 7]>(
            Limit(9, 0, Action::Close),
            make((server.status, server.handles, log)),
            2,
        )
        .await;
        make::<_, ()>((a, b, c, d));
        black_box((&kept, &server.book, &server.request, &peers));
    }
}
fn glue<S, F>(_: fn(Server<S>, Stream, Arc<Log>, Arc<Peers>, u32, bool) -> F) -> *const () {
    std::ptr::drop_in_place::<F> as *const ()
}
pub fn users() {
    black_box(glue(accept::<1, Status, u32, u32, u32, u32>));
    black_box(glue(accept::<2, Gossip, u32, u32, u32, u32>));
    black_box(std::ptr::drop_in_place::<Stream> as *const ());
    black_box(std::ptr::drop_in_place::<Server<Status>> as *const ());
    black_box(std::ptr::drop_in_place::<Server<Gossip>> as *const ());
    timers::<0>();
    timers::<1>();
    timers::<2>();
}
#[inline(never)]
fn timers<const R: u8>() {
    black_box(std::ptr::drop_in_place::<TimedRead<R, Hello<u32, u32, u32, u32>>> as *const ());
    black_box(std::ptr::drop_in_place::<TimedServe<R>> as *const ());
    black_box(std::ptr::drop_in_place::<Read<R, Hello<u32, u32, u32, u32>>> as *const ());
    black_box(std::ptr::drop_in_place::<Serve<R>> as *const ());
}
