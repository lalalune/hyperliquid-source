//! Drive the real metered queue, lock wrappers and FIFO stores with the
//! same inputs as the static #115 replay. Never open a listener or log file.
#![forbid(unsafe_code)]
use chrono::{DateTime, Utc};
use net_utils::channel;
use node115_base::cadence::FlushGate;
use node115_consensus::{
    rpc_block::{self, BlockStore},
    rpc_prefix::Key,
    rpc_store::{self, TransactionStore},
    rpc_updates::{self, Stores, Update},
};
use node115_rpc_store_fifo::{INITIAL_LIMIT, Store};
use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    panic::{AssertUnwindSafe, catch_unwind},
    pin::pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

type Log = Arc<Mutex<Vec<String>>>;
fn key(id: usize) -> Key {
    let mut k = std::array::from_fn(|i| (i * 7) as u8);
    k[24..].copy_from_slice(&id.to_be_bytes());
    k
}
fn number(k: &Key) -> usize {
    let id = usize::from_be_bytes(k[24..].try_into().unwrap());
    assert_eq!(*k, key(id));
    id
}

#[derive(Default)]
struct Txs(Store<Arc<usize>>);
impl TransactionStore<usize> for Txs {
    fn insert(&mut self, key: Key, value: Arc<usize>) {
        self.0.insert(key, value);
    }
}
struct Header([usize; 47]);
#[derive(Default)]
struct Headers(Store<Header>);
impl BlockStore<Header> for Headers {
    fn insert(&mut self, key: Key, value: Header) {
        self.0.insert(key, value);
    }
}

#[derive(Clone, Default)]
struct Pair {
    tx: Arc<Mutex<Txs>>,
    blocks: Arc<Mutex<Headers>>,
    events: Option<Log>,
}
impl Pair {
    fn log(&self, make: impl FnOnce() -> String) {
        if let Some(log) = &self.events {
            log.lock().unwrap().push(make());
        }
    }
    fn inspect<V>(s: &Store<V>, id: impl Fn(&V) -> usize) -> String {
        assert_eq!(s.values().len(), s.order().len());
        if s.order().is_empty() {
            return "-".into();
        }
        s.order()
            .iter()
            .map(|k| format!("{}:{}", number(k), id(&s.values()[k])))
            .collect::<Vec<_>>()
            .join(",")
    }
}

impl Stores<usize, Header> for Pair {
    fn transaction_count(&self) -> usize {
        let n = self.tx.try_lock().unwrap().0.values().len();
        self.log(|| format!("size:1:{n}"));
        n
    }
    fn block_count(&self) -> usize {
        let n = self.blocks.try_lock().unwrap().0.values().len();
        self.log(|| format!("size:0:{n}"));
        n
    }
    fn store_transaction(&self, k: Key, value: Arc<usize>) {
        rpc_store::store_transaction(
            || self.tx.try_lock().unwrap(),
            &k,
            value,
            &0,
            |_| unreachable!(),
        );
        self.log(|| format!("put:1:{}", number(&k)));
    }
    fn store_block(&self, k: Key, value: Box<Header>) {
        rpc_block::store_block(
            || self.blocks.try_lock().unwrap(),
            &k,
            value,
            &0,
            |_| unreachable!(),
        );
        self.log(|| format!("put:0:{}", number(&k)));
    }
}

type Item = Update<usize, Header>;

struct Input(channel::Receiver<Item>, Log, Arc<AtomicUsize>);
impl Input {
    async fn take(&mut self) -> Option<Item> {
        let value = {
            let mut future = pin!(self.0.recv());
            poll_fn(|cx| {
                let result = future.as_mut().poll(cx);
                let tag = match &result {
                    Poll::Pending => 3,
                    Poll::Ready(None) => 2,
                    Poll::Ready(Some(Update::Transaction(..))) => 1,
                    Poll::Ready(Some(Update::Block(..))) => 0,
                };
                self.1.lock().unwrap().push(format!("rx:{tag}"));
                result
            })
            .await
        };
        self.2.store(self.0.pending(), Ordering::Relaxed);
        value
    }
}
impl Drop for Input {
    fn drop(&mut self) {
        self.1.lock().unwrap().push("closed".into());
    }
}

fn check(rows: &[Vec<&str>]) {
    let events = Log::default();
    let stores = Pair {
        events: Some(events.clone()),
        ..Pair::default()
    };
    let (tx, rx) = channel::unbounded();
    let mut sender = Some(tx);
    let pending = Arc::new(AtomicUsize::new(0));
    let mut rx = Input(rx, events.clone(), pending.clone());
    let mut gate = FlushGate::with_interval(60.).unwrap();
    let times = Mutex::new(VecDeque::<u64>::new());
    let due = || {
        let mut times = times.lock().unwrap();
        let ns = times.pop_front().unwrap();
        let stamp = DateTime::<Utc>::from_timestamp(
            (ns / 1_000_000_000) as i64,
            (ns % 1_000_000_000) as u32,
        )
        .unwrap();
        let observed = pending.load(Ordering::Relaxed);
        assert_eq!(observed, times.len());
        events.lock().unwrap().push(format!("time:{ns}:{observed}"));
        gate.tick(&stamp.naive_utc())
    };
    let report = |(title, [(a, n), (b, m)]): rpc_updates::Report| {
        assert_eq!(title, "Rpc store size stats");
        assert_eq!((a, b), ("tx_hash_to_tx", "block_hash_to_signed_block"));
        // Neither store can remain locked across reporting.
        assert_eq!(stores.tx.try_lock().unwrap().0.values().len(), n);
        assert_eq!(stores.blocks.try_lock().unwrap().0.values().len(), m);
        events.lock().unwrap().push(format!("report:{n}:{m}"));
    };
    let mut cx = Context::from_waker(Waker::noop());
    let mut task = Box::pin(rpc_updates::run(
        async move || rx.take().await,
        stores.clone(),
        due,
        report,
    ));
    fn require_send<F: Future + Send>(_: &F) {}
    require_send(&task);
    let mut serial = 0;
    for (index, fields) in rows.iter().enumerate() {
        assert_eq!(fields.len(), 8);
        assert_eq!(fields[1], index.to_string());
        for input in fields[2].split(',') {
            let parts: Vec<_> = input
                .split(':')
                .map(|n| n.parse::<u64>().unwrap())
                .collect();
            let [tag, id, ns] = parts[..] else {
                panic!("bad input")
            };
            match tag {
                0 | 1 => {
                    times.lock().unwrap().push_back(ns);
                    serial += 1;
                    let k = key(id as usize);
                    let item = if tag == 0 {
                        Item::Block(k, Box::new(Header([serial; 47])))
                    } else {
                        Item::Transaction(k, Arc::new(serial))
                    };
                    assert!(sender.as_ref().unwrap().send(item));
                }
                2 => drop(sender.take().unwrap()),
                3 => {}
                _ => panic!("tag {tag}"),
            }
        }
        assert_eq!(
            task.as_mut().poll(&mut cx).is_pending(),
            fields[3] == "1",
            "{fields:?}"
        );
        // Once and contended mutex slow-path calls are checked in the interpreter.
        let expected: Vec<_> = fields[5]
            .split(',')
            .filter(|s| !matches!(*s, "init" | "lock" | "unlock"))
            .collect();
        assert_eq!(
            std::mem::take(&mut *events.lock().unwrap()),
            expected,
            "{fields:?}"
        );
        assert!(times.lock().unwrap().is_empty());
        assert_eq!(
            Pair::inspect(&stores.tx.lock().unwrap().0, |n| **n),
            fields[6]
        );
        assert_eq!(
            Pair::inspect(&stores.blocks.lock().unwrap().0, |h| h.0[0]),
            fields[7]
        );
    }
    assert!(sender.is_none());
    assert_eq!(Arc::strong_count(&stores.tx), 1);
    assert_eq!(Arc::strong_count(&stores.blocks), 1);
}

#[test]
fn every_interpreted_poll() {
    assert_eq!(size_of::<Item>(), 48);
    assert_eq!(size_of::<Header>(), 376);
    let rows = include_str!("polls.tsv")
        .lines()
        .skip(1)
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .collect::<Vec<_>>();
    let mut count = 0;
    for group in rows.chunk_by(|a, b| a[0] == b[0]) {
        check(group);
        count += 1;
    }
    assert_eq!((count, rows.len()), (174, 407));
}

#[test]
fn replacement_and_rollover_at_the_real_bound() {
    let stores = Pair::default();
    let (send, mut rx) = channel::unbounded::<Item>();
    let old = Arc::new(0);
    let replacement = Arc::new(1);
    for n in 0..INITIAL_LIMIT {
        assert!(send.send(Item::Transaction(key(n), old.clone())));
    }
    assert!(send.send(Item::Transaction(key(0), replacement.clone())));
    assert!(send.send(Item::Block(key(0), Box::new(Header([9; 47])))));
    assert_eq!(rx.pending(), INITIAL_LIMIT + 2);
    let mut task = Box::pin(rpc_updates::run(
        async move || rx.recv().await,
        stores.clone(),
        || false,
        |_| unreachable!(),
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(task.as_mut().poll(&mut cx).is_pending());
    assert_eq!(stores.transaction_count(), INITIAL_LIMIT);
    assert_eq!(stores.block_count(), 1);
    assert_eq!(stores.tx.lock().unwrap().0.order().front(), Some(&key(0)));
    assert_eq!(Arc::strong_count(&replacement), 2);
    assert!(send.send(Item::Transaction(key(INITIAL_LIMIT), old.clone())));
    drop(send);
    assert!(task.as_mut().poll(&mut cx).is_ready());
    assert_eq!(Arc::strong_count(&replacement), 1);
    assert_eq!(stores.tx.lock().unwrap().0.order().front(), Some(&key(1)));
    assert!(
        stores
            .blocks
            .lock()
            .unwrap()
            .0
            .values()
            .contains_key(&key(0))
    );
}

#[test]
fn reporting_unwind_releases_a_taken_but_unapplied_value() {
    let (tx, mut rx) = channel::unbounded();
    let value = Arc::new(8);
    let stores = Pair::default();
    assert!(tx.send(Item::Transaction(key(4), value.clone())));
    let mut task = Box::pin(rpc_updates::run(
        async move || rx.recv().await,
        stores.clone(),
        || true,
        |_| panic!("report"),
    ));
    let mut cx = Context::from_waker(Waker::noop());
    let err = catch_unwind(AssertUnwindSafe(|| task.as_mut().poll(&mut cx))).unwrap_err();
    assert_eq!(err.downcast_ref::<&str>().copied(), Some("report"));
    assert_eq!(Arc::strong_count(&value), 1);
    assert_eq!(stores.transaction_count(), 0);
    assert!(!tx.send(Item::Transaction(key(5), value.clone())));
    assert_eq!(Arc::strong_count(&value), 1);
}

#[test]
fn cancelling_a_suspended_worker_releases_its_receiver() {
    let (tx, mut rx) = channel::unbounded();
    let stores = Pair::default();
    let mut task = Box::pin(rpc_updates::run(
        async move || rx.recv().await,
        stores.clone(),
        || true,
        |_| unreachable!(),
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(task.as_mut().poll(&mut cx).is_pending());
    drop(task);
    assert!(!tx.send(Item::Transaction(key(0), Arc::new(0))));
    assert_eq!(Arc::strong_count(&stores.tx), 1);
}
