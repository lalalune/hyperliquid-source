use messages::{Message, PeerView, Task, Words};
use std::hint::black_box;
use tokio::sync::mpsc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::sync::{atomic::AtomicU64, Arc};
type Name = &'static str;
struct Send<T>(mpsc::UnboundedSender<T>, Arc<AtomicU64>, Name, u64);
struct Recv<T>(mpsc::UnboundedReceiver<T>, Arc<AtomicU64>, Name);
#[inline(never)]
fn pair<T>(name: Name) -> (Send<T>, Recv<T>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let stats = Arc::new(AtomicU64::new(0));
    (Send(tx, stats.clone(), name, 5000), Recv(rx, stats, name))
}
#[inline(never)]
fn users<T>(
    tx: mpsc::UnboundedSender<T>,
    rx: mpsc::UnboundedReceiver<T>,
    a: &mut Vec<mpsc::UnboundedReceiver<T>>,
    b: &mut Vec<mpsc::UnboundedSender<T>>,
) {
    a.clear();
    b.clear();
    drop(rx);
    drop(tx);
}
fn main() {
    messages::channel_users();
    macro_rules! keep { ($($t:ty),*)=>{$(black_box(pair::<$t> as fn(_)->_); black_box(users::<$t> as fn(_,_,_,_));)*} }
    keep!(String, u64, PeerView, Task, Words, Message, (u64, [u64; 4]));
}
