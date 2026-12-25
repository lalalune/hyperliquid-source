//! Follows a peer: collect the first state, then pass on every event of a broadcast channel.
use crate::limit::{Before, Plain};
use crate::parts::{Bulk, Lead, Single, Work, make};
use base::{Cache, Event, Payload};
use std::future::Future;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast::Receiver;

pub type Peer = Bulk<26, 60, Lead>;
pub type Index = Bulk<1, 61, u64>;
pub type Tree = Single<62>;
#[repr(C)]
pub struct Wanted {
    range: [u64; 2],
    ports: Vec<u32>,
    tree: Tree,
    count: u64,
}
type Collect = Work<{ 0x1000 / 8 - 9 }, 63, Option<Vec<u8>>, u64>;
type Pass = Work<30, 64, bool, u64>;

async fn gather(wanted: Wanted, plan: [u64; 2]) -> Option<Vec<u8>> {
    let found = make::<_, Collect>((&wanted, plan)).await;
    make::<_, ()>(&wanted);
    found
}
async fn next(events: &mut Receiver<Event>, _id: u64) -> Option<Event> {
    Before(events.recv(), [1]).await.ok()
}
async fn wait(time: Duration) {
    tokio::time::sleep(time).await
}
async fn pause(time: u64) {
    wait(Duration::from_secs(time)).await
}
fn follow(
    shared: Arc<Payload>,
    peer: Peer,
    cache: Arc<Cache>,
    port: u32,
    trusted: bool,
) -> impl Future<Output = ()> {
    async move {
        black_box(&shared);
        black_box(&peer);
        black_box(&cache);
        let wanted: Wanted = make(port);
        make::<_, ()>(());
        let Some(first) = gather(wanted, [1; 2]).await else {
            return;
        };
        make::<_, ()>(&peer);
        let index: Index = make(first);
        make::<_, ()>(&peer);
        let second: Vec<u64> = make(&index);
        make::<_, ()>(&peer);
        let mut events: Receiver<Event> = make(second);
        let mut seen: [u64; 3] = make(());
        loop {
            {
                let Some(Event(a, b, c)) = next(&mut events, 1).await else {
                    break;
                };
                let time: u64 = make(&index);
                let ok = make::<_, Pass>((&peer, a, b, c)).await;
                make::<_, ()>((ok, &time));
            }
            make::<_, Plain<3>>(&peer).await;
            make::<_, ()>(&mut seen);
        }
        pause(1).await;
        make::<_, ()>((&shared, &cache, &index, &mut seen, port, trusted));
    }
}
fn glue<A, B, C, D, E, F>(_: fn(A, B, C, D, E) -> F) -> *const () {
    std::ptr::drop_in_place::<F> as *const ()
}
pub fn users() {
    black_box(glue(follow));
    parts();
}
#[inline(never)]
fn parts() {
    black_box(std::ptr::drop_in_place::<Peer> as *const ());
    black_box(std::ptr::drop_in_place::<Index> as *const ());
    black_box(std::ptr::drop_in_place::<Wanted> as *const ());
    black_box(std::ptr::drop_in_place::<Collect> as *const ());
    black_box(std::ptr::drop_in_place::<Pass> as *const ());
    black_box(std::ptr::drop_in_place::<Receiver<Event>> as *const ());
    black_box(std::ptr::drop_in_place::<tokio::time::Sleep> as *const ());
}
