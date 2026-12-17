//! Bounded outbound worker at node #115 0x5a7f6f0.

use super::client::Outbound;
use std::{net::SocketAddr, sync::Arc, time::Instant};
use tokio::sync::mpsc::Receiver;

/// The queue block at 0x5819530 has 32 slots with 24-byte stride. The
/// seconds and nanoseconds follow the reference-counted buffer pointer.
pub type QueuedFrame = (Arc<Vec<u8>>, Instant);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const _: () = {
    assert!(std::mem::size_of::<QueuedFrame>() == 24);
    assert!(std::mem::offset_of!(QueuedFrame, 0) == 0);
    assert!(std::mem::offset_of!(QueuedFrame, 1) == 8);
};

/// Process each item to completion before polling the next one. Dropping
/// the last sender drains the queue before the worker closes the socket.
pub async fn run(address: SocketAddr, description: String, mut receiver: Receiver<QueuedFrame>) {
    let mut worker = Outbound::new(address, description);
    while let Some((payload, queued)) = receiver.recv().await {
        worker.send(queued, &payload).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::Ipv4Addr, time::Duration};
    use tokio::{io::AsyncReadExt, net::TcpListener, sync::mpsc, time::timeout};

    fn within(future: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async { timeout(Duration::from_secs(10), future).await.unwrap() });
    }

    #[test]
    fn drain_closed_queue_skips_stale_item_and_closes_after_final_frame() {
        within(async {
            let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (tx, rx) = mpsc::channel(34);
            let now = Instant::now();
            let stale = Arc::new(vec![255]);
            tx.try_send((stale.clone(), now - Duration::from_secs(6)))
                .unwrap();
            let mut expected = Vec::new();
            let mut references = Vec::new();
            for i in 0..33 {
                let payload = Arc::new(vec![i]);
                references.push(Arc::downgrade(&payload));
                tx.try_send((payload, now)).unwrap();
                expected.extend_from_slice(&[0, 0, 0, 1, 0, i]);
            }
            assert_eq!(tx.capacity(), 0);
            drop(tx);
            let worker = tokio::spawn(run(server.local_addr().unwrap(), "queue".into(), rx));
            let (mut peer, _) = server.accept().await.unwrap();
            let mut frames = Vec::new();
            peer.read_to_end(&mut frames).await.unwrap();
            worker.await.unwrap();
            assert_eq!(frames, expected);
            assert_eq!(Arc::strong_count(&stale), 1);
            assert!(references.iter().all(|w| w.upgrade().is_none()));
        });
    }

    #[test]
    fn reserved_slot_holds_open_empty_queue_until_released() {
        within(async {
            let (tx, mut rx) = mpsc::channel(1);
            let permit = tx.reserve().await.unwrap();
            rx.close();
            let mut worker =
                std::pin::pin!(run((Ipv4Addr::LOCALHOST, 0).into(), String::new(), rx));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(worker.as_mut().poll(&mut cx).is_pending());
            drop(permit);
            worker.await;
        });
    }
}
