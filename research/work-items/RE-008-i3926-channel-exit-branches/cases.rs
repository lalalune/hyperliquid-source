use super::*;
use messages::View;
use std::collections::BTreeSet;
use std::mem::{align_of, size_of};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;
use std::task::{Context, Poll, Wake, Waker};

fn package<T>(value: T) -> Release<T> {
    Release(ManuallyDrop::new(value))
}

#[test]
fn payload_layout() {
    fn check<T>(bytes: usize) {
        assert_eq!(size_of::<T>(), bytes);
        assert_eq!(size_of::<Release<T>>(), bytes);
        assert_eq!(align_of::<Release<T>>(), align_of::<T>());
        assert_eq!(size_of::<Option<Option<Release<T>>>>(), bytes);
    }
    check::<Task>(64);
    check::<PeerView>(176);
    check::<Message>(376);
}

fn view() -> PeerView {
    PeerView {
        rounds: Vec::new(),
        stakes: Vec::new(),
        jailed: BTreeSet::new(),
        current: None,
        view: View {
            known: BTreeSet::new(),
            active: BTreeSet::new(),
            fixed: [0; 2],
            flag: false,
        },
    }
}

#[test]
fn representative_values() {
    let bytes = Arc::new(vec![7u8, 11]);
    let weak = Arc::downgrade(&bytes);
    let (tx, rx) = mpsc::unbounded_channel();
    let (inner, input) = mpsc::unbounded_channel();
    let (out, mut output) = mpsc::unbounded_channel();
    for i in 0..65 {
        assert!(tx.send(package(view())).is_ok());
        assert!(inner.send(package(Task::Bytes(bytes.clone()))).is_ok());
        assert!(out.send(package(Message::Bytes(bytes.clone()))).is_ok());
        assert!(out.send(package(Message::Tick(i))).is_ok());
    }
    assert_eq!(output.len(), 130);
    drop(bytes);
    drop(inner);
    drop(input);
    assert_eq!(weak.strong_count(), 65);
    output.close();
    assert!(out.send(package(Message::Tick(0))).is_err());
    drop(output);
    assert!(weak.upgrade().is_none());
    drop(out);
    drop(rx);
    assert!(tx.is_closed());
}

struct Record {
    id: usize,
    log: Arc<Mutex<Vec<usize>>>,
    fail: bool,
}

impl Drop for Record {
    fn drop(&mut self) {
        self.log.lock().unwrap().push(self.id);
        assert!(!self.fail, "controlled payload drop");
    }
}

fn drain(n: usize, consumed: usize, sender_first: bool, fail: Option<usize>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let (tx, mut rx) = mpsc::unbounded_channel();
    for id in 0..n {
        assert!(tx
            .send(package(Record {
                id,
                log: log.clone(),
                fail: Some(id) == fail
            }))
            .is_ok());
    }
    for _ in 0..consumed {
        drop(rx.try_recv().unwrap());
    }
    let mut tx = Some(tx);
    if sender_first {
        drop(tx.take());
    }
    let status = catch_unwind(AssertUnwindSafe(|| drop(rx)));
    assert_eq!(status.is_err(), fail.is_some());
    if let Some(tx) = tx {
        assert!(tx.is_closed());
    }
    assert_eq!(*log.lock().unwrap(), (0..n).collect::<Vec<_>>());
    assert_eq!(Arc::strong_count(&log), 1);
}

#[test]
fn once_in_order() {
    for n in [0, 1, 2, 31, 32, 33, 63, 64, 65, 129] {
        for consumed in [0, n / 2, n] {
            for sender_first in [false, true] {
                drain(n, consumed, sender_first, None);
            }
        }
    }
}

#[test]
fn unwind_releases_the_remainder() {
    for index in [0, 31, 32, 64] {
        drain(65, 0, false, Some(index));
    }
}

#[test]
fn parked_receiver_releases_waker() {
    struct WakeCount(AtomicU64);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    for sender_first in [false, true] {
        let (tx, mut rx) = mpsc::unbounded_channel::<Release<Message>>();
        let counter = Arc::new(WakeCount(AtomicU64::new(0)));
        let waker = Waker::from(counter.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(rx.poll_recv(&mut cx), Poll::Pending));
        assert_eq!(Arc::strong_count(&counter), 3);
        if sender_first {
            drop(tx);
            assert_eq!(counter.0.load(std::sync::atomic::Ordering::Relaxed), 1);
            assert!(matches!(rx.poll_recv(&mut cx), Poll::Ready(None)));
            drop(rx);
        } else {
            drop(rx);
            drop(tx);
        }
        drop(waker);
        assert_eq!(Arc::strong_count(&counter), 1);
    }
}
