//! Compare poll order and ownership with #115's 0x5a806f0.
use node_runtime::{
    bincode_fork::{decode_from_slice, standard},
    peer_sync::{NvInput, NvReadError, NvStream, NvWireMessage},
};
use std::{
    cell::{Cell, RefCell},
    future::poll_fn,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
    time::Duration,
};

const TABLE: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-nv-reader/decisions.tsv");
const FRAMES: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-nv-worker/frames.tsv");

type Trace = RefCell<Vec<&'static str>>;

struct Peer<'a>(&'a Trace);
impl Drop for Peer<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push("socket")
    }
}

struct InFlight<'a>(&'a Trace, bool);
impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if self.1 {
            self.0.borrow_mut().push("cancel")
        }
    }
}

struct Deadline<'a>(&'a Trace, &'a Cell<bool>);
impl Future for Deadline<'_> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        self.0.borrow_mut().push("timer");
        if self.1.get() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}
impl Drop for Deadline<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push("drop")
    }
}

pub fn check_reader() {
    let hex = FRAMES.lines().last().unwrap();
    let block: Vec<_> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let mut count = 0;
    for line in TABLE.lines().skip(1) {
        let c: Vec<_> = line.split('\t').collect();
        let mut script = c[0].bytes();
        let trace = Trace::default();
        let elapsed = Cell::new(false);
        let mut stream = NvStream::new(41);
        let (sender, receiver) = stream.start_channel([3, 11]);
        let mut receiver = (c[1] == "0").then_some(receiver);
        let mut cx = Context::from_waker(Waker::noop());
        let result = {
            let mut task = pin!(sender.forward_timed(
                Peer(&trace),
                async |peer, timed, desc, limit, blocking| {
                    assert_eq!(
                        (timed, desc, limit, blocking),
                        (false, "gossip stream msg", 10_000_000, false)
                    );
                    let mut guard = InFlight(peer.0, true);
                    let action = poll_fn(|_| {
                        trace.borrow_mut().push("read");
                        let op = script.next().unwrap();
                        // The clock reports ready on every completion too.
                        // A timer-first implementation loses that race.
                        elapsed.set(op != b'p');
                        match op {
                            b'p' | b't' => Poll::Pending,
                            _ => Poll::Ready(op),
                        }
                    })
                    .await;
                    guard.1 = false;
                    let raw: &[u8] = match action {
                        b'a' => &[1, 1, 0x75],
                        b'v' => &[1, 1, 0xfb, 7, 8],
                        b'b' => &block,
                        b'x' => &[2],
                        b'e' => return Err("frame"),
                        _ => unreachable!(),
                    };
                    trace.borrow_mut().push("decode");
                    decode_from_slice::<NvWireMessage>(raw, standard().with_limit_bytes(limit))
                        .map(|r| r.0)
                        .map_err(|_| "decode")
                },
                |timeout| {
                    assert_eq!(timeout, Duration::from_secs(20));
                    trace.borrow_mut().push("arm20.0");
                    Deadline(&trace, &elapsed)
                },
            ));
            loop {
                match task.as_mut().poll(&mut cx) {
                    Poll::Pending => trace.borrow_mut().push("pending"),
                    Poll::Ready(result) => break result.unwrap_err(),
                }
            }
        };
        assert_eq!(script.next(), None);
        let kind = match result {
            NvReadError::Timeout => {
                assert_eq!(
                    result.to_string(),
                    "lu::timeout nv_stream_msg: deadline has elapsed"
                );
                "timeout"
            }
            NvReadError::Frame(e) => e,
            NvReadError::ReceiverClosed => "closed",
        };
        assert_eq!(kind, c[3]);
        let events: Vec<_> = c[5]
            .split(',')
            .filter(|s| !matches!(*s, "error" | "finish"))
            .collect();
        assert_eq!(*trace.borrow(), events, "{line}");
        let mut rows = String::new();
        if let Some(receiver) = &mut receiver {
            loop {
                let next = receiver.poll_input(
                    &mut cx,
                    |_| panic!("lag"),
                    |tx| {
                        rows.push(match tx.as_bytes() {
                            [0x75] => 'a',
                            [0xfb] => 'v',
                            _ => unreachable!(),
                        });
                        true
                    },
                );
                match next {
                    Poll::Ready(None) => break,
                    Poll::Ready(Some(Ok(NvInput::Transaction { sent: true, .. }))) => {}
                    Poll::Ready(Some(Ok(NvInput::Block(_)))) => rows.push('b'),
                    _ => panic!("queue not drained: {line}"),
                }
            }
        }
        assert_eq!(rows, c[4].trim_matches('-'));
        count += 1;
    }
    assert_eq!(count, 501);
}

#[test]
fn deadline_cancellation_and_drain_follow_the_producer() {
    check_reader()
}

#[test]
fn cancelling_pending_input_releases_socket_before_receiver_observes_eof() {
    let mut stream = NvStream::new(41);
    let (sender, mut receiver) = stream.start_channel([3, 11]);
    let trace = Trace::default();
    let elapsed = Cell::new(false);
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut task = pin!(sender.forward_timed(
            Peer(&trace),
            async |peer, _, _, _, _| {
                let _read = InFlight(peer.0, true);
                std::future::pending::<Result<NvWireMessage, ()>>().await
            },
            |_| Deadline(&trace, &elapsed),
        ));
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert!(
            receiver
                .poll_input(&mut cx, |_| panic!(), |_| panic!())
                .is_pending()
        );
    }
    assert_eq!(*trace.borrow(), ["timer", "cancel", "drop", "socket"]);
    assert!(matches!(
        receiver.poll_input(&mut cx, |_| panic!(), |_| panic!()),
        Poll::Ready(None)
    ));
}
