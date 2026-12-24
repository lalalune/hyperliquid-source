//! Model of the node #115 task that updates the consensus stores for the RPC. MIT.
//!
//! The task poll is the subject. The channel, clock, timed lock, log and map bodies are stand-ins: only their
//! arguments, layout and place in the control flow are meant to agree with #115.
#![allow(dead_code)]
use parking_lot::Mutex;
use std::{
    any::type_name,
    collections::BTreeMap,
    future::Future,
    hint::black_box,
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
};

/// Opaque use that may panic.
#[inline(never)]
fn check<T>(value: &T) {
    black_box(value);
    assert!(black_box(true));
}
/// Repeats a call until a stand-in is too large to inline.
macro_rules! fill { ($e:expr) => {{ seven!($e); seven!($e); seven!($e); seven!($e); seven!($e); seven!($e) }}; }
macro_rules! seven { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e }}; }

pub mod clock {
    use super::*;
    #[derive(Clone, Copy)]
    pub struct Time(pub [u32; 3]);
    #[inline(never)]
    pub fn now() -> Time {
        check(&());
        Time(black_box([0; 3]))
    }
    /// Limits how often something is done.
    pub struct Ticker(pub [u64; 3]);
    impl Ticker {
        #[inline(never)]
        pub fn due(&mut self, now: &Time) -> bool {
            check(&(&self.0, now));
            black_box(false)
        }
    }
}
pub mod unbounded {
    use super::*;
    use std::future::poll_fn;
    /// Receiver in the shape of tokio's unbounded one.
    pub struct Receiver<T> { chan: Arc<Chan<T>> }
    pub struct Chan<T> { queue: Mutex<Vec<T>> }
    impl<T> Receiver<T> {
        pub fn new() -> Self { Self { chan: Arc::new(Chan { queue: Mutex::new(Vec::new()) }) } }
        pub async fn recv(&mut self) -> Option<T> { poll_fn(|cx| self.poll_recv(cx)).await }
        #[inline]
        fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<T>> {
            fill!(check(&(&self.chan, &cx)));
            match self.chan.queue.lock().pop() {
                Some(item) => Poll::Ready(Some(item)),
                None if black_box(true) => Poll::Pending,
                None => Poll::Ready(None),
            }
        }
    }
    impl<T> Drop for Receiver<T> { fn drop(&mut self) { fill!(check(&self.chan)); } }
}
pub mod channel {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    /// Receiver that keeps the length of its queue. The last two words are not used by the task.
    pub struct Receiver<T> { pub inner: unbounded::Receiver<T>, pub len: Arc<AtomicUsize>, pub name: &'static str }
    impl<T> Receiver<T> {
        pub async fn recv(&mut self) -> Option<T> {
            let item = self.inner.recv().await;
            if item.is_some() { self.len.fetch_sub(1, Ordering::Relaxed); }
            item
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);
/// Part of a signed block with a drop of its own.
pub struct Parts(pub [u64; 44]);
impl Drop for Parts { fn drop(&mut self) { fill!(check(&self.0)); } }
pub struct SignedBlock { hashes: Vec<Hash>, rest: Parts }
pub struct TxBlock { hash: Hash }
/// One update of the stores.
pub enum Message { Block { hash: Hash, block: Box<SignedBlock> }, Tx { hash: Hash, block: Arc<TxBlock> } }

mod rpc {
    use super::*;
    pub const FILE: &str = "node/src/consensus/rpc.rs";
    /// Lock whose waits are measured.
    #[repr(C)]
    pub struct Timed<T> { pub data: Mutex<T>, pub stats: [u64; 12] }
    type Place = (&'static str, u32);
    #[track_caller]
    pub fn scope<R, F: FnOnce() -> R>(stats: &[u64; 12], body: F, kind: Option<&u64>) -> R {
        fill!(check(&(stats, kind, std::panic::Location::caller())));
        body()
    }
    /// Map with 56 more bytes of state.
    pub struct Recent<K, V> { pub map: BTreeMap<K, V>, pub rest: [u64; 7] }
    impl<K: Ord, V> Timed<Recent<K, V>> {
        /// The place is captured but not used, as in #115.
        #[track_caller]
        #[inline(always)]
        pub fn len(&self, place: Place, kind: Option<&u64>) -> usize {
            scope(&self.stats, || { let len = self.data.lock().map.len(); fill!(check(&(len, type_name::<V>()))); let _place = &place; len }, kind)
        }
        #[track_caller]
        #[inline(always)]
        pub fn insert(&self, key: K, value: V, place: Place, kind: Option<&u64>) where K: Copy {
            scope(&self.stats, || { self.data.lock().map.insert(key, value); fill!(check(&place)); }, kind)
        }
    }
    pub struct Row { pub title: &'static str, pub counts: [(&'static str, usize); 2] }
    pub struct Log<T> { pub rows: Vec<T> }
    impl<T> Log<T> {
        pub fn add(&mut self, row: T) -> clock::Time {
            let now = clock::now();
            fill!(check(&(&self.rows, &row, &now)));
            self.rows.push(row);
            now
        }
    }
    static ENABLED: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

    pub struct Store {
        pub txs: Arc<Timed<Recent<Hash, Arc<TxBlock>>>>,
        pub blocks: Arc<Timed<Recent<Hash, Box<SignedBlock>>>>,
    }
    impl Store {
        #[inline]
        fn apply(&self, message: Message) {
            match message {
                Message::Tx { hash, block } => self.txs.insert(hash, block, (FILE, 175), None),
                Message::Block { hash, block } => self.blocks.insert(hash, block, (FILE, 172), None),
            }
        }
    }
    /// Starts the task.
    #[inline(never)]
    pub fn start(
        mut messages: channel::Receiver<Message>, store: Store, log: Arc<Mutex<Log<Row>>>, mut ticker: clock::Ticker,
    ) -> Pin<Box<dyn Future<Output = ()>>> {
        Box::pin(async move {
            while let Some(message) = messages.recv().await {
                if ticker.due(&clock::now()) {
                    let txs = store.txs.len((FILE, 112), None);
                    let blocks = store.blocks.len((FILE, 113), None);
                    let _ = &*ENABLED;
                    log.lock().add(Row {
                        title: "Rpc store size stats",
                        counts: [("tx_hash_to_tx", txs), ("block_hash_to_signed_block", blocks)],
                    });
                }
                store.apply(message);
            }
        })
    }
}
use rpc::*;

/// Second caller of the stand-ins, so that they stay separate functions, as in #115.
#[inline(never)]
fn others(store: &Store, log: &Mutex<Log<Row>>) {
    let kind = black_box(7);
    for stats in [&store.txs.stats, &store.blocks.stats] { scope(stats, || (), Some(&kind)); }
    check(&store.txs.len((FILE, 1), Some(&kind)));
    check(&store.blocks.len((FILE, 2), Some(&kind)));
    let block = Box::new(SignedBlock { hashes: Vec::new(), rest: Parts([0; 44]) });
    store.txs.insert(Hash([1; 32]), Arc::new(TxBlock { hash: Hash([2; 32]) }), (FILE, 3), Some(&kind));
    store.blocks.insert(Hash([1; 32]), block, (FILE, 4), Some(&kind));
    log.lock().add(Row { title: "", counts: [("", 0); 2] });
}
fn timed<K, V>() -> Arc<Timed<Recent<K, V>>> {
    Arc::new(Timed { data: Mutex::new(Recent { map: BTreeMap::new(), rest: black_box([0; 7]) }), stats: black_box([0; 12]) })
}
#[inline(never)]
pub fn run() {
    let messages = channel::Receiver { inner: unbounded::Receiver::new(), len: Arc::default(), name: black_box("rpc") };
    let store = Store { txs: timed(), blocks: timed() };
    let log = Arc::new(Mutex::new(Log { rows: Vec::new() }));
    others(&store, &log);
    let mut future = black_box(start(messages, store, log, clock::Ticker(black_box([0; 3]))));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    while future.as_mut().poll(&mut cx).is_pending() {}
}
