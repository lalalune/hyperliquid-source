//! One question on a stream and its answer under a time limit; the end closes a broadcast channel.
use crate::limit::{Action, Behind, Limit, Stream, limits};
use crate::parts::{Work, make};
use crate::wire::read;
use base::Event;
use std::future::Future;
use std::hint::black_box;
use tokio::sync::broadcast::Sender;

limits!();
type Inner = Work<{ 0x308 / 8 - 9 }, 52, Option<[u64; 4]>, u64>;
type Timed = Behind<4, Inner>;
async fn answer(stream: &mut Stream, limit: Limit) -> Option<[u64; 4]> {
    let work = frame::<[u64; 4]>(stream, [1; 7], 4, 5);
    limited::<_, Timed, _, [u64; 4], _>(limit, work, [1u64; 2], 1).await
}
fn exchange(mut stream: Stream, end: Sender<Event>, plan: [u64; 6]) -> impl Future<Output = ()> {
    async move {
        black_box(&stream);
        black_box(&end);
        let found = answer(&mut stream, Limit(plan[1], 0, Action::Close)).await;
        make::<_, ()>((&stream, &end, found, plan));
    }
}
fn glue<F>(_: fn(Stream, Sender<Event>, [u64; 6]) -> F) -> *const () {
    std::ptr::drop_in_place::<F> as *const ()
}
pub fn users() {
    black_box(glue(exchange));
    parts();
    crate::wire::waits();
}
#[inline(never)]
fn parts() {
    black_box(std::ptr::drop_in_place::<Inner> as *const ());
    black_box(std::ptr::drop_in_place::<Sender<Event>> as *const ());
    black_box(Sender::<Event>::send as fn(&_, _) -> _);
}
