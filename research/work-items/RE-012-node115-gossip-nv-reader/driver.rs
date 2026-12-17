//! Real framed reads under paused Tokio time. Only in-memory duplex streams.
#[path = "../../../src/node-runtime/tests/nv_reader.rs"]
mod cases;

use net_utils::tcp::{asynchronous::Stream, encode_frame};
use node_runtime::peer_sync::{NvInput, NvReadError, NvStream, NvWireMessage};
use std::{
    net::Ipv4Addr,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncWriteExt, duplex},
    time::{Instant, sleep},
};

async fn drive(prefix: usize, compressed: bool, complete: bool, late: bool) {
    let (mut tx, rx) = duplex(32768);
    let mut stream = NvStream::new(41);
    let (sender, mut receiver) = stream.start_channel([3, 11]);
    let channel = Stream::new(rx, Ipv4Addr::LOCALHOST, 4004);
    let mut body = if compressed {
        vec![1, 251, 0, 8]
    } else {
        vec![1, 8]
    };
    let len = if compressed { 2048 } else { 8 };
    body.resize(body.len() + len, 0x61);
    let (wire, used) = encode_frame(&body, 4004).unwrap();
    assert_eq!(used, compressed);
    let start = Instant::now();
    let write = async {
        if late {
            sleep(Duration::from_secs(1)).await;
        }
        tx.write_all(&wire[..prefix]).await.unwrap();
        if complete {
            sleep(Duration::from_secs(19)).await;
            tx.write_all(&wire[prefix..]).await.unwrap();
            tx.write_all(&wire[..prefix]).await.unwrap();
        }
    };
    let read = sender.forward_timed(
        channel,
        async |stream, timed, description, limit, blocking| {
            stream
                .read_bincode::<NvWireMessage>(timed, description, limit, blocking)
                .await
        },
        sleep,
    );
    let ((), result) = tokio::join!(write, read);
    let error = result.unwrap_err();
    if prefix < 5 || late {
        assert!(matches!(error, NvReadError::Timeout), "{error}");
    } else {
        assert!(matches!(error, NvReadError::Frame(_)));
        assert_eq!(
            error.to_string(),
            "lu::timeout tcp_read_exact: deadline has elapsed"
        );
    }
    assert_eq!(
        start.elapsed(),
        Duration::from_secs(if complete { 39 } else { 20 })
    );
    let mut cx = Context::from_waker(Waker::noop());
    if complete {
        let row = receiver.poll_input(
            &mut cx,
            |_| panic!(),
            |data| {
                assert_eq!(data.as_bytes(), vec![0x61; len]);
                true
            },
        );
        assert!(matches!(
            row,
            Poll::Ready(Some(Ok(NvInput::Transaction { sent: true, .. })))
        ));
    }
    assert!(matches!(
        receiver.poll_input(&mut cx, |_| panic!(), |_| panic!()),
        Poll::Ready(None)
    ));
    assert!(tx.write_all(&[1]).await.is_err());
}

async fn errors() {
    for (payload, fragment) in [
        (vec![2], "bincode"),
        (vec![1, 10, 0], "bincode"),
        (vec![1, 1, 4], "receiver closed"),
    ] {
        let (mut tx, rx) = duplex(256);
        let wire = encode_frame(&payload, 4004).unwrap().0;
        tx.write_all(&wire).await.unwrap();
        let mut stream = NvStream::new(41);
        let (sender, receiver) = stream.start_channel([3, 11]);
        drop(receiver);
        let start = Instant::now();
        let error = sender
            .forward_timed(
                Stream::new(rx, Ipv4Addr::LOCALHOST, 4004),
                async |stream, timed, description, limit, blocking| {
                    stream
                        .read_bincode::<NvWireMessage>(timed, description, limit, blocking)
                        .await
                },
                sleep,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains(fragment), "{error}");
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}

fn main() {
    cases::check_reader();
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(async {
            for prefix in [0, 1, 4, 5, 6, 10] {
                for compressed in [false, true] {
                    for complete in [false, true] {
                        drive(prefix, compressed, complete, false).await;
                    }
                    if prefix >= 5 {
                        drive(prefix, compressed, false, true).await;
                    }
                }
            }
            errors().await;
        });
    println!("501 poll schedules, 30 framed timeouts and 3 immediate errors passed");
}
