//! Node #115 RPC constructor probe. Layouts inferred, unresolved calls stay external.
#![allow(dead_code)]
use std::future::Future;
use std::sync::Arc;
use up::*;
type Inbox = tokio::sync::mpsc::UnboundedReceiver<Update>;
pub struct Receiver(Inbox, Arc<Counter>, &'static str);

pub struct Stores(Arc<Tx>, Arc<Block>);
#[inline(always)]
pub fn teardown(rx: Receiver, store: Stores, rxs: &mut Vec<Receiver>, stores: &mut Vec<Stores>) {
    rxs.clear();
    stores.clear();
    drop((rx, store))
}
pub enum Update {
    // The key uses 32 bytes. Trailing bytes and payload types are witnesses.
    Block([u8; 39], Box<Header>),
    Tx([u8; 39], Arc<Vec<u8>>),
}
extern "Rust" {
    fn apply(stores: &Stores, owner: &Owner, gate: &mut Gate, item: Update);
}
// The constructor stores 60.0 and zero. Only the 24-byte layout matters here.
#[repr(C)]
pub struct Gate(f64, u32, std::mem::MaybeUninit<[u32; 3]>);

impl Receiver {
    async fn recv(&mut self) -> Option<Update> {
        let update = self.0.recv().await?;
        self.1.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        Some(update)
    }
}
#[inline(always)]
pub fn worker(mut rx: Receiver, stores: Stores, owner: Arc<Owner>, mut gate: Gate) -> Job {
    Box::pin(async move {
        while let Some(item) = rx.recv().await {
            unsafe { apply(&stores, &owner, &mut gate, item) }
        }
    })
}
include!("alloc.rs");
use std::collections::VecDeque;
use std::sync::Once;
#[repr(C)]
pub struct Config<T> {
    queue: VecDeque<[u8; 32]>,
    items: L1Map<Digest, T>,
    limit: usize,
    mode: bool,
}
fn config<T>(mode: bool) -> Config<T> {
    Config {
        queue: VecDeque::new(),
        items: L1Map::Small(VecDeque::new()),
        limit: 100000,
        mode,
    }
}
pub struct Sender(
    tokio::sync::mpsc::UnboundedSender<Update>,
    Arc<Counter>,
    &'static str,
    usize,
);
type Job = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;
extern "Rust" {
    fn start_tx(c: Config<Arc<Vec<u8>>>, source: &std::panic::Location<'_>) -> Tx;
    fn start_block(c: Config<Header>, source: &std::panic::Location<'_>) -> Block;

    fn launch_impl(name: &str, kind: u32, job: Job);
    fn init_hook();
}
#[inline(never)]
#[track_caller]
pub fn tx(c: Config<Arc<Vec<u8>>>) -> Tx {
    unsafe { start_tx(c, std::panic::Location::caller()) }
}
#[inline(never)]
#[track_caller]
pub fn block(c: Config<Header>) -> Block {
    unsafe { start_block(c, std::panic::Location::caller()) }
}
#[inline(never)]
pub fn channel(name: &'static str, n: usize) -> (Sender, Receiver) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let counter = Arc::new(Counter::new(0));
    (
        Sender(tx, counter.clone(), name, n),
        Receiver(rx, counter, name),
    )
}
#[inline(never)]
pub fn launch(name: &str, kind: u32, job: Job) {
    unsafe { launch_impl(name, kind, job) }
}
static INIT: Once = Once::new();
#[no_mangle]
pub fn construct(owner: Arc<Owner>) -> (Stores, Sender) {
    let txconfig = config(true);
    let transactions = Arc::new(tx(txconfig));
    let headers = Arc::new(block(config(cfg!(same_mode))));
    let stores = Stores(transactions, headers);
    let (send, receive) = channel("rpc update", if cfg!(wrong_limit) { 4999 } else { 5000 });
    let cloned = Stores(stores.0.clone(), stores.1.clone());
    let job = worker(
        receive,
        cloned,
        owner,
        Gate(60., 0, std::mem::MaybeUninit::uninit()),
    );
    spawn(job);
    (stores, send)
}
// Additional users keep the call boundaries and the dynamic job cleanup visible.
// These are harness inputs, outside the reconstruction claim.
#[no_mangle]
pub fn retain() {
    std::hint::black_box((
        channel as *const (),
        tx as *const (),
        block as *const (),
        launch as *const (),
        teardown as *const (),
    ));
}

#[no_mangle]
pub fn discard(job: Job) {
    drop(job)
}
#[no_mangle]
pub fn spawn_another(arg: Job) {
    let job: Job = Box::pin(async move { arg.await });
    INIT.call_once(|| unsafe { init_hook() });
    launch("other", 1, job)
}

#[inline(always)]
fn spawn(job: Job) {
    INIT.call_once(|| unsafe { init_hook() });
    launch("consensus rpc store", 1, job);
}

const _: () = {
    assert!(size_of::<Tx>() == 808 && size_of::<Block>() == 808);
    assert!(size_of::<Update>() == 48);
    assert!(size_of::<Config<Header>>() == 80);
    assert!(size_of::<(Sender, Receiver)>() == 72);
    assert!(size_of::<(Stores, Sender)>() == 56);
};
