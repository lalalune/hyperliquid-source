//! Node #115 0x2b7a140 and 0x5a645e0. Exercise actual frame bytes,
//! including errors at each of the two serializer calls at 0x232b860.
#![cfg(feature = "async-tcp")]

use bincode_fork::{ByteVec, Encode, EncodeError, EncoderImpl, Writer};
use net_utils::{
    AbciStreamGreeting as Greeting, Direction::Out, GreetingHash, decompress_size_prepended,
    tcp::asynchronous::Stream,
};
use std::{cell::Cell, net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, duplex};

const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 118);

fn run(f: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn live_and_rejection_replies_preserve_their_wire_tags() {
    run(async {
        let mut wire = Vec::new();
        let mut stream = Stream::new(&mut wire, PEER, 4110);
        let msg = Arc::new(Greeting::Kind3);
        stream.write_abci_greeting(&msg, false).await.unwrap();
        assert_eq!(Arc::strong_count(&msg), 1);
        for rejection in [Greeting::Kind2, Greeting::Kind4, Greeting::Kind5] {
            stream.write_rejection_greeting(&rejection).await.unwrap();
        }
        assert_eq!(stream.totals(Out).requested, 24);
        drop(stream);
        assert_eq!(
            wire,
            [3, 2, 4, 5].map(|tag| [0, 0, 0, 1, 0, tag]).as_flattened()
        );
    });
}

#[test]
fn state_greeting_uses_a_blocking_region_and_standard_varints() {
    let msg = Arc::new(Greeting::Kind1 {
        field0: 250,
        field1: 251,
        field2: 65_536,
    });
    let mut wire = Vec::new();
    let send = async |wire: &mut Vec<u8>| {
        Stream::new(wire, PEER, 4111)
            .write_abci_greeting(&msg, true)
            .await
            .unwrap();
    };
    // The current-thread runtime rejects block_in_place before the write.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(send(&mut wire))));
    assert!(result.is_err());
    assert!(wire.is_empty());
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap()
        .block_on(send(&mut wire));
    assert_eq!(wire, [0, 0, 0, 10, 0, 1, 250, 251, 251, 0, 252, 0, 0, 1, 0]);
}

struct Probe {
    calls: Cell<u8>,
    fail_at: u8,
}

impl Encode for Probe {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        let pass = self.calls.get() + 1;
        self.calls.set(pass);
        encoder.write_u8(0xab)?;
        if pass == self.fail_at {
            return Err(EncodeError::OtherString("injected".to_owned()));
        }
        if pass == 1 {
            encoder.write_u8(0xcd)?;
        }
        Ok(())
    }
}

#[test]
fn either_encode_error_sends_one_empty_frame_then_the_next_write_uses_its_actual_length() {
    run(async {
        let mut wire = Vec::new();
        let mut stream = Stream::new(&mut wire, PEER, 4112);
        for fail_at in [1, 2, 0] {
            let value = Probe {
                calls: Cell::new(0),
                fail_at,
            };
            stream
                .write_bincode(&value, false, "send abci greeting")
                .await
                .unwrap();
            assert_eq!(value.calls.get(), if fail_at == 1 { 1 } else { 2 });
        }
        assert_eq!(stream.totals(Out).requested, 16);
        assert_eq!(stream.totals(Out).blocks, 0);
        drop(stream);
        assert_eq!(wire, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0xab]);
    });
}

#[test]
fn empty_fallback_still_propagates_a_write_failure() {
    run(async {
        let (tx, rx) = duplex(1);
        drop(rx);
        let mut stream = Stream::new(tx, PEER, 4113);
        let value = Probe {
            calls: Cell::new(0),
            fail_at: 2,
        };
        let err = stream
            .write_bincode(&value, false, "send abci greeting")
            .await
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert_eq!(value.calls.get(), 2);
        assert_eq!(stream.totals(Out).requested, 5);
    });
}

#[test]
fn greeting_deadline_uses_twenty_seconds_without_reencoding_on_resume() {
    run(async {
        let (tx, mut rx) = duplex(1);
        let mut stream = Stream::new(tx, PEER, 4114);
        let value = Probe {
            calls: Cell::new(0),
            fail_at: 0,
        };
        let start = tokio::time::Instant::now();
        let err = stream
            .write_bincode(&value, false, "send abci greeting")
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "lu::timeout tcp_chunk: deadline has elapsed"
        );
        assert!(
            (Duration::from_secs(20)..Duration::from_millis(20_005)).contains(&start.elapsed())
        );
        assert_eq!(value.calls.get(), 2);
        assert_eq!(stream.totals(Out).requested, 6);
        drop(stream);
        let mut prefix = Vec::new();
        rx.read_to_end(&mut prefix).await.unwrap();
        assert_eq!(prefix, [0]);
    });
}

#[test]
fn compression_uses_encoded_size_and_listener_port() {
    run(async {
        for (port, n, compressed) in [
            (4115, 952, false),
            (4116, 953, true),
            (3998, 953, false),
            (3999, 953, false),
        ] {
            let msg = Arc::new(Greeting::Kind0 {
                blob: ByteVec(vec![0x61; n]),
                height: 7,
                hash: Box::new(GreetingHash::Signatures {
                    first: [0; 32],
                    left: vec![],
                    right: vec![],
                    last: [1; 32],
                }),
            });
            let mut wire = Vec::new();
            let mut stream = Stream::new(&mut wire, PEER, port);
            stream.write_abci_greeting(&msg, false).await.unwrap();
            let totals = stream.totals(Out);
            drop(stream);
            assert_eq!(totals.requested, wire.len() as u64);
            assert_eq!(totals.blocks, u64::from(compressed));
            assert_eq!(
                u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize,
                wire.len() - 5
            );
            assert_eq!(wire[4], u8::from(compressed));
            let body = if compressed {
                decompress_size_prepended(&wire[5..], 1025).unwrap()
            } else {
                wire[5..].to_vec()
            };
            let mut expected = vec![0, 251];
            expected.extend((n as u16).to_le_bytes());
            expected.extend(vec![0x61; n]);
            expected.push(7);
            expected.extend([0; 35]);
            expected.extend([1; 32]);
            assert_eq!(body, expected);
        }
    });
}

#[test]
fn dropping_a_pending_greeting_releases_the_borrow_without_sending_the_rest() {
    use std::{pin::pin, task::Poll};
    run(async {
        let (tx, mut rx) = duplex(3);
        let mut stream = Stream::new(tx, PEER, 4117);
        let msg = Arc::new(Greeting::Kind3);
        {
            let mut write = pin!(stream.write_abci_greeting(&msg, false));
            std::future::poll_fn(|cx| {
                assert!(write.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        assert_eq!(Arc::strong_count(&msg), 1);
        assert_eq!(stream.totals(Out).requested, 6);
        drop(stream);
        let mut wire = Vec::new();
        rx.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire, [0; 3]);
    });
}

#[test]
fn blocking_cache_initialization_follows_encode_and_precedes_frame_write() {
    // Exercise the same initialization sentinel as the typed reader.
    const ENDING_SLASH: &str = "/fixture/cham/";
    if !std::env::args().any(|arg| arg == ENDING_SLASH) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                std::thread::current().name().unwrap(),
                ENDING_SLASH,
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let mut wire = Vec::new();
    let mut stream = Stream::new(&mut wire, PEER, 4118);
    runtime
        .block_on(stream.write_rejection_greeting(&Greeting::Kind2))
        .unwrap();
    let value = Probe {
        calls: Cell::new(0),
        fail_at: 2,
    };
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.block_on(stream.write_bincode(&value, true, "send abci greeting"))
    }))
    .unwrap_err();
    assert!(
        panic
            .downcast_ref::<&str>()
            .unwrap()
            .contains("arg.ends_with")
    );
    assert_eq!(value.calls.get(), 2);
    assert_eq!(stream.totals(Out).requested, 6);
    drop(stream);
    assert_eq!(wire, [0, 0, 0, 1, 0, 2]);
}

#[test]
fn rejection_io_error_is_released_once_before_the_frame_write() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct IoPayload(Arc<AtomicUsize>);

    impl Drop for IoPayload {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl std::fmt::Display for IoPayload {
        fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str("injected I/O error")
        }
    }

    impl std::error::Error for IoPayload {}

    struct Failing(Arc<AtomicUsize>);

    impl Encode for Failing {
        fn encode<W: Writer>(&self, _: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
            Err(EncodeError::Io {
                inner: std::io::Error::other(IoPayload(self.0.clone())),
                index: 0,
            })
        }
    }

    run(async {
        let drops = Arc::new(AtomicUsize::new(0));
        let value = Failing(drops.clone());
        // One byte of capacity forces Pending in the five-byte empty frame.
        let (tx, mut rx) = duplex(1);
        let mut stream = Stream::new(tx, PEER, 4115);
        let mut write = std::pin::pin!(stream.write_bincode(&value, false, "rejection"));
        std::future::poll_fn(|cx| {
            assert!(write.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        let reader = tokio::spawn(async move {
            let mut frame = [1; 5];
            rx.read_exact(&mut frame).await.unwrap();
            frame
        });
        write.await.unwrap();
        assert_eq!(reader.await.unwrap(), [0; 5]);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    });
}
