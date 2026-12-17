use super::*;
use crate::channel::unbounded;
use std::{
    cell::Cell,
    net::Ipv4Addr,
    pin::pin,
    task::{Context, Waker},
};
use tokio::{
    io::{AsyncReadExt, DuplexStream, duplex},
    time::{advance, timeout},
};

fn socket(capacity: usize) -> (Stream<DuplexStream>, DuplexStream) {
    let (socket, remote) = duplex(capacity);
    (Stream::new(socket, Ipv4Addr::LOCALHOST, 4001), remote)
}

const SECOND: Duration = Duration::from_secs(1);

#[tokio::test(start_paused = true)]
async fn messages_preserve_the_running_delay_and_shutdown_keeps_checks_live() {
    let (stream, mut remote) = socket(64);
    let (tx, rx) = unbounded();
    let mut cx = Context::from_waker(Waker::noop());
    let notifications = Cell::new(0);
    let attempts = Cell::new(0);
    let mut worker = pin!(run::<true>(
        stream,
        rx,
        3,
        async || {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 3 {
                anyhow::bail!("offline");
            }
            Ok(())
        },
        || notifications.set(notifications.get() + 1)
    ));
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    advance(9 * SECOND).await;
    let frame = Arc::new(vec![41, 42]);
    assert!(tx.send(frame.clone()));
    assert!(tx.send(Arc::new(vec![])));
    drop(tx);
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    assert_eq!(Arc::strong_count(&frame), 1);
    let mut wire = [0; 12];
    timeout(SECOND, remote.read_exact(&mut wire))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wire, [0, 0, 0, 2, 0, 41, 42, 0, 0, 0, 0, 0]);
    assert_eq!((attempts.get(), notifications.get()), (0, 0));
    advance(SECOND).await;
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    assert_eq!((attempts.get(), notifications.get()), (1, 1));
    advance(10 * SECOND).await;
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    assert_eq!((attempts.get(), notifications.get()), (2, 1));
    let end = timeout(11 * SECOND, worker).await.unwrap();
    assert_eq!((end.successful_checks, notifications.get()), (2, 1));
    assert_eq!(end.reason, "peer verification failed: offline");
}

#[tokio::test(start_paused = true)]
async fn check_blocks_sends_and_the_next_delay_starts_after_it_returns() {
    let (stream, mut remote) = socket(64);
    let (tx, rx) = unbounded();
    let mut cx = Context::from_waker(Waker::noop());
    let checks = Cell::new(0);
    let mut worker = pin!(run::<false>(
        stream,
        rx,
        0,
        async || {
            checks.set(checks.get() + 1);
            tokio::time::sleep(4 * SECOND).await;
            Ok(())
        },
        || {}
    ));
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    advance(10 * SECOND).await;
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    assert_eq!(checks.get(), 1);
    let item = Arc::new(vec![1]);
    assert!(tx.send(item.clone()));
    advance(3 * SECOND).await;
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    assert_eq!(Arc::strong_count(&item), 2);
    advance(SECOND).await;
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    assert_eq!(Arc::strong_count(&item), 1);
    let mut wire = [0; 6];
    timeout(SECOND, remote.read_exact(&mut wire))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wire, [0, 0, 0, 1, 0, 1]);
    advance(9 * SECOND).await;
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    assert_eq!(checks.get(), 1);
    advance(SECOND).await;
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    assert_eq!(checks.get(), 2);
}

#[tokio::test(start_paused = true)]
async fn kind_four_skips_checks_but_still_terminates_on_write_error() {
    let (stream, remote) = socket(64);
    let (tx, rx) = unbounded();
    let mut worker = pin!(run::<false>(stream, rx, 4, async || panic!(), || panic!()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    advance(10 * SECOND).await;
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    drop(remote);
    assert!(tx.send(Arc::new(vec![1])));
    let end = timeout(SECOND, worker).await.unwrap();
    assert_eq!(end.successful_checks, 0);
    assert!(!end.reason.is_empty());
}

async fn blocked_writer<const EXPLICIT: bool>(seconds: u32) {
    let (stream, _remote) = socket(1);
    let (tx, rx) = unbounded();
    let frame = Arc::new(vec![7]);
    assert!(tx.send(frame.clone()));
    let mut worker = pin!(run::<EXPLICIT>(
        stream,
        rx,
        0,
        async || panic!(),
        || panic!()
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    advance((seconds - 1) * SECOND).await;
    assert!(worker.as_mut().poll(&mut cx).is_pending());
    assert_eq!(Arc::strong_count(&frame), 2);
    advance(SECOND).await;
    let end = worker.as_mut().poll(&mut cx);
    let std::task::Poll::Ready(disconnect) = end else {
        panic!("chunk did not expire after {seconds} seconds");
    };
    assert_eq!(
        disconnect.reason,
        "lu::timeout tcp_chunk: deadline has elapsed"
    );
    assert_eq!(Arc::strong_count(&frame), 1);
    assert!(!tx.send(frame.clone()));
}

#[tokio::test(start_paused = true)]
async fn caller_at_2ad03b2_selects_sixty_seconds() {
    blocked_writer::<true>(60).await;
}

#[tokio::test(start_paused = true)]
async fn caller_at_2ad43da_selects_twenty_seconds() {
    blocked_writer::<false>(20).await;
}

#[tokio::test(start_paused = true)]
async fn cancelling_blocked_write_releases_pending_and_queued_buffers() {
    let (stream, _remote) = socket(1);
    let (tx, rx) = unbounded();
    let frame = Arc::new(vec![7]);
    assert!(tx.send(frame.clone()));
    assert!(tx.send(frame.clone()));
    {
        let mut worker = pin!(run::<true>(stream, rx, 0, async || panic!(), || panic!()));
        assert!(
            worker
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(Arc::strong_count(&frame), 3);
    }
    assert_eq!(Arc::strong_count(&frame), 1);
    assert!(!tx.send(frame));
}
