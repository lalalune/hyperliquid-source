//! RE-012, node #115. The consensus listener connection loop at 0x2af8be0,
//! driven through owned in-process byte streams. No sockets are opened.
#![cfg(feature = "async-tcp")]

use net_utils::compress_prepend_size;
use net_utils::tcp::asynchronous::Stream;
use net_utils::tcp::connection::{Next, serve};
use std::cell::{Cell, RefCell};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, ReadBuf};

const LIMIT: usize = 11_000_000;

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn frame(payload: &[u8], flag: u8) -> Vec<u8> {
    let mut wire = (payload.len() as u32).to_be_bytes().to_vec();
    wire.push(flag);
    wire.extend_from_slice(payload);
    wire
}

/// Owned byte script. Each ready poll yields at most `step` bytes and is
/// preceded by a self-waking Pending, so every read crosses a suspension.
struct Script {
    bytes: Vec<u8>,
    at: Rc<Cell<usize>>,
    step: usize,
    pause: bool,
    stall: bool,
    dropped: Rc<Cell<bool>>,
}

impl AsyncRead for Script {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let at = self.at.get();
        if self.stall && at == self.bytes.len() {
            return Poll::Pending;
        }
        self.pause = !self.pause;
        if self.pause {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let take = self.step.min(buf.remaining()).min(self.bytes.len() - at);
        buf.put_slice(&self.bytes[at..at + take]);
        self.at.set(at + take);
        Poll::Ready(Ok(()))
    }
}

impl Drop for Script {
    fn drop(&mut self) {
        self.dropped.set(true);
    }
}

#[derive(Default)]
struct Observed {
    frames: RefCell<Vec<Vec<u8>>>,
    alerts: RefCell<Vec<String>>,
    released: RefCell<Vec<(IpAddr, u16, bool)>>,
}

struct Case {
    at: Rc<Cell<usize>>,
    dropped: Rc<Cell<bool>>,
    seen: Rc<Observed>,
}

/// Serve `bytes` to completion and record what the loop did.
fn serve_script(
    bytes: Vec<u8>,
    step: usize,
    v4: Ipv4Addr,
    ip: IpAddr,
    port: u16,
    mut decide: impl FnMut(&[u8]) -> Next,
) -> Case {
    let at = Rc::new(Cell::new(0));
    let dropped = Rc::new(Cell::new(false));
    let seen = Rc::new(Observed::default());
    let script = Script {
        bytes,
        at: at.clone(),
        step,
        pause: false,
        stall: false,
        dropped: dropped.clone(),
    };
    let stream = Stream::new(script, v4, port);
    let (alerts, frames, released) = (seen.clone(), seen.clone(), seen.clone());
    let still_open = dropped.clone();
    run(serve(
        stream,
        ip,
        port,
        false,
        move |message| alerts.alerts.borrow_mut().push(message.to_string()),
        move |bytes| {
            let next = decide(&bytes);
            frames.frames.borrow_mut().push(bytes);
            next
        },
        move |ip, port| {
            released
                .released
                .borrow_mut()
                .push((ip, port, still_open.get()))
        },
    ));
    Case { at, dropped, seen }
}

fn assert_torn_down(case: &Case, ip: IpAddr, port: u16) {
    // One release, observed while the stream was still open, then the drop.
    assert_eq!(*case.seen.released.borrow(), [(ip, port, false)]);
    assert!(case.dropped.get());
}

#[test]
fn fragmented_frames_reuse_one_stream_until_a_read_fails() {
    let v4 = Ipv4Addr::new(192, 0, 2, 30);
    let (ip, port) = (IpAddr::V4(v4), 4001);
    let mut compressible = Vec::new();
    for i in 0..1500u32 {
        compressible.push((i % 7) as u8);
    }
    let encoded = compress_prepend_size(&compressible).unwrap();
    let mut wire = frame(b"abc", 0);
    wire.extend(frame(&encoded, 1));
    wire.extend(frame(&[], 0));
    // Only marker one selects decompression (0x2b791c6).
    wire.extend(frame(&[0x42], 2));
    let total = wire.len();
    // Two header bytes, then EOF inside the fifth header.
    wire.extend([0, 0]);
    let case = serve_script(wire, 1, v4, ip, port, |_| Next::Continue);
    assert_eq!(
        *case.seen.frames.borrow(),
        [b"abc".to_vec(), compressible, Vec::new(), vec![0x42]]
    );
    assert!(case.seen.alerts.borrow().is_empty());
    assert_eq!(case.at.get(), total + 2);
    assert_torn_down(&case, ip, port);
    // Four complete frames plus the five-byte request that hit EOF.
    let observer = Stream::new(io::empty(), v4, port);
    assert_eq!(
        observer.totals(net_utils::Direction::In).requested,
        total as u64 + 5
    );
}

#[test]
fn an_exact_limit_raw_frame_continues_and_one_more_byte_closes() {
    let v4 = Ipv4Addr::new(192, 0, 2, 31);
    let (ip, port) = (IpAddr::V4(v4), 4001);
    let mut wire = frame(&vec![7; LIMIT], 0);
    let first = wire.len();
    wire.extend(((LIMIT + 1) as u32).to_be_bytes());
    wire.push(0);
    // The over-limit body is never requested.
    wire.extend([9; 9]);
    let case = serve_script(wire, 1_000_003, v4, ip, port, |_| Next::Continue);
    let frames = case.seen.frames.borrow();
    assert_eq!(frames.len(), 1);
    assert!(frames[0].len() == LIMIT && frames[0].iter().all(|&b| b == 7));
    assert_eq!(
        *case.seen.alerts.borrow(),
        [
            r#"tcp read bytes over limit @@ [desc: "consensus connection bytes 192.0.2.31:4001"] @ [len: 11000001] @ [max_len: 11000000]"#
        ]
    );
    assert_eq!(case.at.get(), first + 5);
    assert_torn_down(&case, ip, port);
}

#[test]
fn an_exact_declared_lz4_size_continues_and_one_more_closes_after_the_frame() {
    let v4 = Ipv4Addr::new(192, 0, 2, 32);
    let (ip, port) = (IpAddr::V4(v4), 4001);
    let zeros = vec![0; LIMIT];
    let mut wire = frame(&compress_prepend_size(&zeros).unwrap(), 1);
    // A one-literal block that declares one byte too many (0x477f8f9).
    let mut over = ((LIMIT + 1) as u32).to_le_bytes().to_vec();
    over.extend([0x10, 0xaa]);
    wire.extend(frame(&over, 1));
    let consumed = wire.len();
    wire.extend(frame(b"next", 0));
    let case = serve_script(wire, 4096, v4, ip, port, |_| Next::Continue);
    assert_eq!(*case.seen.frames.borrow(), [zeros]);
    assert!(case.seen.alerts.borrow().is_empty());
    // The rejected body was read in full, yet the connection still closes.
    assert_eq!(case.at.get(), consumed);
    assert_torn_down(&case, ip, port);
}

#[test]
fn malformed_compression_and_truncated_input_close_the_connection() {
    let v4 = Ipv4Addr::new(192, 0, 2, 33);
    let (ip, port) = (IpAddr::V4(v4), 4003);
    let mut truncated_body = frame(&[1; 10], 0);
    truncated_body.truncate(5 + 3);
    for (wire, consumed) in [
        // Fifteen literals are announced but no length byte follows.
        (frame(&[4, 0, 0, 0, 0xf0], 1), 10),
        (truncated_body, 8),
        (vec![0, 0], 2),
        (Vec::new(), 0),
    ] {
        let case = serve_script(wire, 2, v4, ip, port, |_| Next::Continue);
        assert!(case.seen.frames.borrow().is_empty());
        assert_eq!(case.at.get(), consumed);
        assert_torn_down(&case, ip, port);
    }
}

#[test]
fn the_consumer_decides_whether_the_stream_is_reused() {
    let v4 = Ipv4Addr::new(192, 0, 2, 34);
    let (ip, port) = (IpAddr::V4(v4), 4004);
    let mut wire = frame(b"1", 0);
    wire.extend(frame(b"2", 0));
    let consumed = wire.len();
    wire.extend(frame(b"3", 0));
    let case = serve_script(wire, 3, v4, ip, port, |bytes| match bytes {
        b"2" => Next::Close,
        _ => Next::Continue,
    });
    assert_eq!(*case.seen.frames.borrow(), [b"1".to_vec(), b"2".to_vec()]);
    assert_eq!(case.at.get(), consumed);
    assert_torn_down(&case, ip, port);
}

#[test]
fn an_ipv6_peer_is_described_without_brackets() {
    let v4 = Ipv4Addr::new(192, 0, 2, 35);
    let (ip, port) = (IpAddr::V6(Ipv6Addr::LOCALHOST), 4001);
    let wire = [0xff, 0xff, 0xff, 0xff, 1].to_vec();
    let case = serve_script(wire, 5, v4, ip, port, |_| Next::Continue);
    assert_eq!(
        *case.seen.alerts.borrow(),
        [
            r#"tcp read bytes over limit @@ [desc: "consensus connection bytes ::1:4001"] @ [len: 4294967295] @ [max_len: 11000000]"#
        ]
    );
    assert_torn_down(&case, ip, port);
}

#[test]
fn dropping_a_pending_connection_closes_it_without_release() {
    let v4 = Ipv4Addr::new(192, 0, 2, 36);
    let at = Rc::new(Cell::new(0));
    let dropped = Rc::new(Cell::new(false));
    let released = Rc::new(Cell::new(0));
    let script = Script {
        bytes: frame(b"ok", 0).into_iter().chain([0, 0, 0]).collect(),
        at: at.clone(),
        step: 64,
        pause: false,
        stall: true,
        dropped: dropped.clone(),
    };
    let count = released.clone();
    run(async {
        let mut cx = Context::from_waker(Waker::noop());
        let mut task = pin!(serve(
            Stream::new(script, v4, 4005),
            IpAddr::V4(v4),
            4005,
            false,
            |_| panic!("unexpected alert"),
            |bytes| {
                assert_eq!(bytes, b"ok");
                Next::Continue
            },
            move |_, _| count.set(count.get() + 1),
        ));
        for _ in 0..8 {
            assert!(task.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(at.get(), 10);
        assert!(!dropped.get());
    });
    assert!(dropped.get());
    assert_eq!(released.get(), 0);
}

#[test]
fn the_peer_observes_a_closed_stream_after_an_oversized_frame() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let v4 = Ipv4Addr::new(192, 0, 2, 37);
    let (ip, port) = (IpAddr::V4(v4), 4006);
    run(async {
        let (mut peer, server) = tokio::io::duplex(64);
        let frames = RefCell::new(Vec::new());
        let released = Cell::new(0);
        // Both writes fit in the in-process buffer before the loop starts.
        peer.write_all(&frame(b"first", 0)).await.unwrap();
        peer.write_all(&[0, 0xa7, 0xd8, 0xc1, 0]).await.unwrap();
        serve(
            Stream::new(server, v4, port),
            ip,
            port,
            false,
            |_| {},
            |bytes| {
                frames.borrow_mut().push(bytes);
                Next::Continue
            },
            |_, _| released.set(released.get() + 1),
        )
        .await;
        assert_eq!(*frames.borrow(), [b"first".to_vec()]);
        assert_eq!(released.get(), 1);
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
        let error = peer.write_all(&frame(b"again", 0)).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    });
}
