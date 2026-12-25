//! The accepting side: a listener with two limited tables and the status of the peers.
use crate::parts::{Bulk, Delay, Pair, Work, make, pause};
use std::future::Future;
use std::hint::black_box;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

pub type Config = Pair<0, 30>;
pub type Status = Bulk<55, 31, u64>;
pub struct Limited(Arc<Semaphore>, Bulk<90, 32, u64>);
type Accept = Work<24, 33, (), u64>;

fn listen(config: Config, port: u32, limit: u32) -> impl Future<Output = ()> {
    async move {
        black_box(&config);
        let status: Status = make(());
        let peers: Limited = make(());
        let guests: Limited = make(());
        let listener: TcpListener = pause([1; 8], limit, 2).await;
        make::<_, Accept>((&listener, limit)).await;
        black_box((&config, &status, &peers, &guests, port, limit));
    }
}
fn glue<F>(_: fn(Config, u32, u32) -> F) -> *const () {
    std::ptr::drop_in_place::<F> as *const ()
}
pub fn users() {
    black_box(glue(listen));
    parts();
}
#[inline(never)]
fn parts() {
    black_box(std::ptr::drop_in_place::<Delay<TcpListener>> as *const ());
    black_box(std::ptr::drop_in_place::<Config> as *const ());
    black_box(std::ptr::drop_in_place::<Status> as *const ());
    black_box(std::ptr::drop_in_place::<Limited> as *const ());
    black_box(std::ptr::drop_in_place::<Bulk<90, 32, u64>> as *const ());
    black_box(std::ptr::drop_in_place::<Accept> as *const ());
    black_box(std::ptr::drop_in_place::<TcpListener> as *const ());
}
