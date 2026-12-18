use super::*;
use std::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Wake, Waker},
};

#[derive(Default)]
struct Signal(AtomicUsize);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Relaxed);
    }
}

#[test]
fn empty_repoll_registers_and_cancellation_does_not_consume() {
    let (tx, mut rx) = unbounded();
    let signal = Arc::new(Signal::default());
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    {
        let mut pending = pin!(rx.recv());
        assert_eq!(pending.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(pending.as_mut().poll(&mut cx), Poll::Pending);
        assert!(tx.send(Box::new(7)));
        assert_eq!(signal.0.load(Relaxed), 1);
    }
    assert_eq!(rx.pending(), 1);
    assert_eq!(
        pin!(rx.recv()).poll(&mut cx),
        Poll::Ready(Some(Box::new(7)))
    );
    assert_eq!(rx.pending(), 0);
    drop(tx);
    assert_eq!(pin!(rx.recv()).poll(&mut cx), Poll::Ready(None));
    assert_eq!(rx.pending(), 0);
}

#[test]
fn last_sender_wakes_registered_receiver_without_changing_count() {
    let (tx, mut rx) = unbounded::<Box<u8>>();
    let last = tx.clone();
    let signal = Arc::new(Signal::default());
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    {
        let mut pending = pin!(rx.recv());
        assert_eq!(pending.as_mut().poll(&mut cx), Poll::Pending);
        drop(tx);
        assert_eq!(signal.0.load(Relaxed), 0);
        drop(last);
        assert_eq!(signal.0.load(Relaxed), 1);
        assert_eq!(pending.as_mut().poll(&mut cx), Poll::Ready(None));
    }
    assert_eq!(rx.pending(), 0);
}

#[test]
fn close_preserves_buffered_items_and_rolls_back_after_disposal() {
    struct Observe {
        count: Arc<AtomicUsize>,
        seen: Arc<AtomicUsize>,
    }
    impl Drop for Observe {
        fn drop(&mut self) {
            self.seen.store(self.count.load(Relaxed), Relaxed);
        }
    }
    let (tx, mut rx) = unbounded();
    let seen = Arc::new(AtomicUsize::new(0));
    let item = || Observe {
        count: tx.pending.clone(),
        seen: seen.clone(),
    };
    assert!(tx.send(item()));
    rx.inner.close();
    assert!(!tx.send(item()));
    assert_eq!(seen.load(Relaxed), 2);
    assert_eq!(rx.pending(), 1);
    drop(rx.blocking_recv().unwrap());
    assert_eq!(seen.load(Relaxed), 0);
    assert!(rx.blocking_recv().is_none());
    assert_eq!(rx.pending(), 0);
}

#[test]
fn blocking_receive_drains_across_blocks_with_shared_producers() {
    let (tx, mut rx) = unbounded();
    let second = tx.clone();
    for i in 0..97 {
        let sender = if i % 2 == 0 { &tx } else { &second };
        assert!(sender.send(Box::new(i)));
        assert_eq!(rx.pending(), i + 1);
    }
    drop((tx, second));
    for i in 0..97 {
        assert_eq!(rx.blocking_recv(), Some(Box::new(i)));
        assert_eq!(rx.pending(), 96 - i);
    }
    assert!(rx.blocking_recv().is_none());
    assert_eq!(rx.pending(), 0);
}

#[test]
fn failed_send_drops_nonclone_value_when_receiver_is_gone() {
    let (tx, rx) = unbounded();
    let alive = Arc::new(());
    drop(rx);
    assert!(!tx.send(Box::new(alive.clone())));
    assert_eq!(Arc::strong_count(&alive), 1);
    assert_eq!(tx.pending.load(Relaxed), 0);
}

#[test]
fn replacing_cancelled_waiter_receives_frame_sent_by_old_waker_drop() {
    // #115 0x5ce91fb releases the registration before 0x5ce920b drops
    // the old waker. Publish in that gap before the repoll at 0x2ced7d3.
    struct PublishOnDrop {
        tx: std::sync::Weak<Sender<Arc<Vec<u8>>>>,
        wakes: Arc<Signal>,
    }

    impl Wake for PublishOnDrop {
        fn wake(self: Arc<Self>) {
            self.wakes.clone().wake();
        }
    }

    impl Drop for PublishOnDrop {
        fn drop(&mut self) {
            if let Some(tx) = self.tx.upgrade() {
                tx.send(Arc::new(vec![42]));
            }
        }
    }

    let (tx, mut rx) = unbounded();
    let tx = Arc::new(tx);
    let old_signal = Arc::new(Signal::default());
    {
        let old = Waker::from(Arc::new(PublishOnDrop {
            tx: Arc::downgrade(&tx),
            wakes: old_signal.clone(),
        }));
        let mut cancelled = pin!(rx.recv());
        assert_eq!(
            cancelled.as_mut().poll(&mut Context::from_waker(&old)),
            Poll::Pending
        );
    }
    assert_eq!(rx.pending(), 0);

    let signal = Arc::new(Signal::default());
    let replacement = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&replacement);
    assert_eq!(
        pin!(rx.recv()).poll(&mut cx),
        Poll::Ready(Some(Arc::new(vec![42])))
    );
    assert_eq!(old_signal.0.load(Relaxed), 0);
    assert_eq!(signal.0.load(Relaxed), 1);
    assert_eq!(rx.pending(), 0);
    drop(tx);
    assert_eq!(signal.0.load(Relaxed), 1);
    assert_eq!(pin!(rx.recv()).poll(&mut cx), Poll::Ready(None));
}

#[test]
fn blocking_receive_in_runtime_leaves_both_owners_and_meter_intact() {
    // At 0x5ab6e4f the runtime guard precedes both queue probes.
    let (tx, mut rx) = unbounded();
    let shared = Arc::new(17);
    assert!(tx.send((Box::new(9), shared.clone())));
    drop(tx);
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt.block_on(async { rx.blocking_recv() })
    }))
    .unwrap_err();
    let text = panic.downcast_ref::<String>().unwrap();
    assert!(text.starts_with("Cannot block the current thread from within a runtime."));
    assert_eq!(rx.pending(), 1);
    let (unique, delivered) = rx.blocking_recv().unwrap();
    assert_eq!(*unique, 9);
    assert!(Arc::ptr_eq(&shared, &delivered));
    assert_eq!(rx.pending(), 0);
    for _ in 0..2 {
        assert!(rx.blocking_recv().is_none());
        assert_eq!(rx.pending(), 0);
    }
}

#[test]
fn blocking_forward_drains_both_outputs_independently() {
    // Cross the 32-slot queue boundary on both paths. Unselected items
    // must keep their position on the main queue.
    for close_replay in [false, true] {
        for close_output in [false, true] {
            let (tx, rx) = unbounded();
            let (replay, mut copies) = unbounded();
            let (out, mut originals) = unbounded();
            let meters = [
                rx.pending.clone(),
                copies.pending.clone(),
                originals.pending.clone(),
            ];
            let values: Vec<_> = (0..100).map(Arc::new).collect();
            for v in &values {
                assert!(tx.send(v.clone()));
            }
            drop(tx);
            if close_replay {
                copies.inner.close();
            }
            if close_output {
                originals.inner.close();
            }
            rx.blocking_forward(replay, out, |item| (**item % 3 == 0).then(|| item.clone()));
            assert_eq!(meters[0].load(Relaxed), 0);
            assert_eq!(copies.pending(), if close_replay { 0 } else { 34 });
            assert_eq!(originals.pending(), if close_output { 0 } else { 100 });
            for v in &values {
                if !close_output {
                    assert!(Arc::ptr_eq(&originals.blocking_recv().unwrap(), v));
                }
                if !close_replay && **v % 3 == 0 {
                    assert!(Arc::ptr_eq(&copies.blocking_recv().unwrap(), v));
                }
                assert_eq!(Arc::strong_count(v), 1);
            }
            assert!(copies.blocking_recv().is_none());
            assert!(originals.blocking_recv().is_none());
            assert!(meters.iter().all(|m| m.load(Relaxed) == 0));
        }
    }
}

#[test]
fn rejected_copy_is_dropped_before_original_even_when_both_queues_close() {
    struct Witness(Arc<AtomicUsize>, usize);
    impl Drop for Witness {
        fn drop(&mut self) {
            assert_eq!(self.0.fetch_add(1, Relaxed), self.1);
        }
    }
    let (tx, rx) = unbounded();
    let (replay, copies) = unbounded();
    let (out, originals) = unbounded();
    let order = Arc::new(AtomicUsize::new(0));
    assert!(tx.send(Witness(order.clone(), 1)));
    drop((tx, copies, originals));
    rx.blocking_forward(replay, out, |item| Some(Witness(item.0.clone(), 0)));
    assert_eq!(order.load(Relaxed), 2);
}
