// MIT. Layouts and call boundaries from the RE-008 RPC constructor and store
// cleanup packets. Names of private types are hypotheses.
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::Arc;
use up::*;

type Inbox = tokio::sync::mpsc::UnboundedReceiver<Update>;
type Job = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

pub struct Receiver(Inbox, Arc<Counter>, &'static str);
pub struct Sender(
    tokio::sync::mpsc::UnboundedSender<Update>,
    Arc<Counter>,
    &'static str,
    usize,
);
pub struct Stores(Arc<Tx>, Arc<Block>);

#[repr(C)]
pub struct Gate(f64, u32, std::mem::MaybeUninit<[u32; 3]>);

pub struct Config<T> {
    queue: VecDeque<Digest>,
    items: L1Map<Digest, T>,
    mode: bool,
    limit: usize,
}

fn config<T>(mode: bool) -> Config<T> {
    Config {
        queue: VecDeque::new(),
        items: L1Map::Small(VecDeque::new()),
        mode,
        limit: 100_000,
    }
}

impl Receiver {
    async fn recv(&mut self) -> Option<Update> {
        let update = self.0.recv().await?;
        self.1.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        Some(update)
    }
}

// The wrappers retain the observed locations of the two profiled locks.
// In tests only, provide local implementations at these boundaries.
#[cfg(not(test))]
extern "Rust" {
    fn start_tx(c: Config<Arc<Vec<u8>>>, source: &std::panic::Location<'_>) -> Tx;
    fn start_block(c: Config<Header>, source: &std::panic::Location<'_>) -> Block;
    fn apply(stores: &Stores, owner: &Owner, gate: &mut Gate, item: Update);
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
    #[cfg(test)]
    checks::at_channel(&counter);
    (
        Sender(tx, counter.clone(), name, n),
        Receiver(rx, counter, name),
    )
}

fn spawn<F: Future<Output = ()> + Send + 'static>(job: F) {
    shared::spawn("consensus rpc store", Box::pin(job));
}

// At 0x4faf560 the individual transaction handle is live during the
// second allocation. Its temporary is dead before the channel returns.
// The outer pair owns both originals until the successful return.
#[no_mangle]
pub fn construct(owner: Arc<Owner>) -> (Stores, Sender) {
    let mut gate = Gate(60., 0, std::mem::MaybeUninit::uninit());
    let mut txconfig = config(false);
    txconfig.mode = true;
    let stores = {
        let transactions = Arc::new(tx(txconfig));
        let headers_by_consensus_hash = Arc::new(block(config(cfg!(same_mode))));
        Stores(transactions, headers_by_consensus_hash)
    };
    let (send, mut incoming_rpc_updates) = channel("rpc update", maximum());
    let cloned = Stores(stores.0.clone(), stores.1.clone());
    spawn(async move {
        while let Some(item) = incoming_rpc_updates.recv().await {
            let timing = &mut gate;
            unsafe { apply(&cloned, &owner, timing, item) }
        }
    });
    (stores, send)
}

fn maximum() -> usize {
    if cfg!(wrong_limit) {
        4999
    } else {
        5000
    }
}

// Secondary users hold the call boundaries open. These functions do
// not contribute any bytes to the measured constructor.
#[inline(always)]
pub fn teardown(rx: Receiver, store: Stores, rxs: &mut Vec<Receiver>, stores: &mut Vec<Stores>) {
    rxs.clear();
    stores.clear();
    drop((rx, store))
}

#[no_mangle]
pub fn retain() {
    std::hint::black_box((
        channel as *const (),
        tx as *const (),
        block as *const (),
        shared::launch as *const (),
        teardown as *const (),
        std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<Digest, Header>>
            as *const (),
        std::ptr::drop_in_place::<BTreeMap<Digest, Arc<Vec<u8>>>> as *const (),
    ));
}

#[no_mangle]
pub fn discard(job: Job) {
    drop(job)
}

#[no_mangle]
pub fn spawn_another(arg: Job) {
    let job: Job = Box::pin(async move { arg.await });
    shared::spawn("other", job)
}

const _: () = {
    assert!(size_of::<Tx>() == 808 && size_of::<Block>() == 808);
    assert!(size_of::<Update>() == 48 && size_of::<Gate>() == 24);
    assert!(size_of::<Config<Header>>() == 80);
    assert!(std::mem::offset_of!(Config<Header>, mode) == 72);
    assert!(std::mem::offset_of!(Config<Header>, limit) == 64);
    assert!(size_of::<(Sender, Receiver)>() == 72);
    assert!(size_of::<(Stores, Sender)>() == 56);
};
