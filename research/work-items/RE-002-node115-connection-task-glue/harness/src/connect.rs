//! One outgoing connection: two sockets, two senders and shared tables, with pauses between the attempts.
use crate::parts::{Delay, Pair, Single, make, pause};
use base::{Rings, Rows, Trees};
use std::hint::black_box;
use std::sync::Arc;
use tokio::net::TcpStream;

pub type Names = Pair<1, 20>;
pub type Tasks = Pair<1, 21>;
pub type Queue = Single<22>;
/// The address, with the largest niche of all captured values behind plain words.
pub struct Target([u64; 3], bool);
pub struct Tables(Arc<Rings>, Arc<Rows>);
pub struct Socket(TcpStream, u64);

async fn connect(names: Names, addr: Target, limit: u64) {
    let title: String = make(limit);
    let tasks: Tasks = make(addr);
    let queue: Queue = make(());
    let tables: Tables = make(());
    let trees: Arc<Trees> = make(());
    let socket: Socket = pause([1; 8], 1, 2).await;
    let second: Socket = pause([2; 8], 1, 2).await;
    let third: () = pause([3; 8], 1, 2).await;
    black_box(&title);
    make::<_, ()>((names, tasks, queue, tables, trees, socket, second, third));
}
fn glue<F>(_: fn(Names, Target, u64) -> F) -> *const () {
    std::ptr::drop_in_place::<F> as *const ()
}
pub fn users() {
    black_box(glue(connect));
    parts();
}
#[inline(never)]
fn parts() {
    black_box(std::ptr::drop_in_place::<Delay<Socket>> as *const ());
    black_box(std::ptr::drop_in_place::<Delay<()>> as *const ());
    black_box(std::ptr::drop_in_place::<Names> as *const ());
    black_box(std::ptr::drop_in_place::<Tasks> as *const ());
    black_box(std::ptr::drop_in_place::<Queue> as *const ());
    black_box(std::ptr::drop_in_place::<Tables> as *const ());
    black_box(std::ptr::drop_in_place::<TcpStream> as *const ());
}
