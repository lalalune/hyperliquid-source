//! One accepted session: read a request, write the answer; and the task that runs it under a time limit with its permits.
use crate::limit::{Before, Behind, Limit, Stream, limits};
use crate::parts::{Lead, Work, make};
use crate::wire::read;
use base::{Log, Seen, Table, Version};
use std::future::Future;
use std::hint::black_box;
use std::sync::Arc;
use tokio::sync::OwnedSemaphorePermit;

limits!();
pub struct Shared(Arc<Seen>, Arc<Table>);
pub struct Row(base::Part, [u64; 48]);
type Write = Work<{ 0x2e8 / 8 - 9 }, 53, u64, u64>;
type Timed = Work<{ 0x568 / 8 - 9 }, 54, Option<()>, u64>;
async fn write(stream: &mut Stream, bytes: &[u8], limit: [u64; 2]) -> u64 {
    make::<_, Write>((stream, bytes, limit)).await
}
async fn send(stream: &mut Stream, rows: &Option<Vec<Row>>) -> u64 {
    let bytes: Vec<u8> = make(rows);
    Before(write(stream, &bytes, [1; 2]), [1; 2]).await
}
pub struct Rule(Lead, [u64; 3]);
fn session(
    log: Arc<Log>,
    mut stream: Stream,
    shared: Shared,
    version: Arc<Version>,
    rule: Rule,
    plan: [u64; 10],
) -> impl Future<Output = Option<()>> {
    async move {
        black_box(&log);
        black_box(&stream);
        black_box(&shared);
        black_box(&version);
        let name: Vec<u8> = make(&rule);
        let Some(request) = Behind([1; 6], frame::<Vec<u8>>(&mut stream, [1; 7], 4, 5)).await else {
            return None;
        };
        make::<_, ()>(&name);
        let sizes: [u64; 5] = make(());
        let rows: Option<Vec<Row>> = make(request);
        let done = send(&mut stream, &rows).await;
        make::<_, ()>((&log, &shared, &version, &name, done, plan, &sizes, &rule));
        None
    }
}
fn task<F: Future<Output = Option<()>>>(
    work: F,
    log: Arc<Log>,
    permits: (OwnedSemaphorePermit, OwnedSemaphorePermit),
    limit: (Limit, [u64; 2]),
) -> impl Future<Output = ()> {
    async move {
        let done = limited::<_, Timed, _, [u64; 4], _>(limit.0, work, (), 1).await;
        make::<_, ()>((&log, &permits, done, &limit));
    }
}
fn glue<A, B, C, D, E, G, F>(_: fn(A, B, C, D, E, G) -> F) -> *const () {
    std::ptr::drop_in_place::<F> as *const ()
}
fn owner<W: Future<Output = Option<()>>, A, B, C, D, E, G>(_: fn(A, B, C, D, E, G) -> W) {
    fn end<A, B, C, D, F>(_: fn(A, B, C, D) -> F) -> *const () {
        std::ptr::drop_in_place::<F> as *const ()
    }
    black_box(end(task::<W>));
}
pub fn users() {
    owner(session);
    black_box(glue(session));
    parts();
}
#[inline(never)]
fn parts() {
    black_box(std::ptr::drop_in_place::<Timed> as *const ());
    black_box(std::ptr::drop_in_place::<Write> as *const ());
    black_box(std::ptr::drop_in_place::<Shared> as *const ());
    black_box(std::ptr::drop_in_place::<Option<Vec<Row>>> as *const ());
    black_box(std::ptr::drop_in_place::<Vec<Row>> as *const ());
    black_box(std::ptr::drop_in_place::<(OwnedSemaphorePermit, OwnedSemaphorePermit)> as *const ());
}
