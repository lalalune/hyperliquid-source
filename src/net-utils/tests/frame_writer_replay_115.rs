//! RE-012 #3911: replay the scripted poll_write vectors that the #115 frame
//! writer (shell 0x5ab6ce0, body poll 0x5ab5be0) produced under
//! tools/x86_115.py against `Stream::write_frame`.
//!
//! Vectors: research/work-items/RE-012-i3911-frame-writer-replay/vectors.tsv,
//! derived from artifacts/node/115/hl-node (SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//! Each poll gets the same scripted socket results as the native replay. The
//! test compares the Pending/Ready sequence, the buffer length offered at
//! every poll_write call, the requested-byte counter after every poll, the
//! exact bytes accepted by the socket (raw and LZ4 frames), the final result
//! and the LZ4 output counters.
//!
//! The listener writer 0x2b7a290 (write_timed with the body inlined) gives
//! the same vectors on the same scripts
//! (research/work-items/RE-012-i3911-listener-writer-replay/vectors.tsv).
//! Its chunks.tsv holds frames above one 4,000,000-byte chunk, replayed on
//! both #115 writers; there the accepted bytes are given as a prefix length
//! of the raw frame, which verify.py checks on the #115 side.
#![cfg(feature = "async-tcp")]

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use net_utils::Direction::Out;
use net_utils::tcp::asynchronous::Stream;
use tokio::io::AsyncWrite;

const VECTORS: &str = "../../research/work-items/RE-012-i3911-frame-writer-replay/vectors.tsv";
const LISTENER_VECTORS: &str =
    "../../research/work-items/RE-012-i3911-listener-writer-replay/vectors.tsv";
const CHUNK_VECTORS: &str =
    "../../research/work-items/RE-012-i3911-listener-writer-replay/chunks.tsv";

enum Event {
    Accept(usize),
    Pending,
    Error,
}

#[derive(Default)]
struct Script {
    events: VecDeque<Event>,
    offered: Vec<usize>,
    written: Vec<u8>,
}

struct Socket(Arc<Mutex<Script>>);

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut script = self.0.lock().unwrap();
        script.offered.push(buf.len());
        match script.events.pop_front().expect("script exhausted") {
            Event::Pending => Poll::Pending,
            Event::Error => Poll::Ready(Err(io::Error::other("scripted"))),
            Event::Accept(n) => {
                let n = n.min(buf.len());
                script.written.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }
        }
    }

    // TcpStream's flush is a no-op; the #115 writer makes no flush call.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Same generator as verify.py's `payload(n, seed)`.
fn payload(n: usize, seed: usize) -> Vec<u8> {
    let base = format!("hyperliquid node 115 frame writer {seed} ");
    let mut out = Vec::with_capacity(n + base.len() + 1);
    let mut i = 0usize;
    while out.len() < n {
        out.extend_from_slice(base.as_bytes());
        out.push(i as u8);
        i += 1;
    }
    out.truncate(n);
    out
}

/// Polls separated by `|`; `T` marks a poll whose timer has expired.
fn parse_script(script: &str) -> Vec<(Vec<Event>, bool)> {
    script
        .split('|')
        .map(|chunk| {
            let (elapse, body) = match chunk.strip_prefix('T') {
                Some(rest) => (true, rest),
                None => (false, chunk),
            };
            let events = body
                .split(';')
                .filter(|t| !t.is_empty())
                .map(|t| match t {
                    "p" => Event::Pending,
                    "x" => Event::Error,
                    n => Event::Accept(n.parse().unwrap()),
                })
                .collect();
            (events, elapse)
        })
        .collect()
}

fn classify(error: &anyhow::Error) -> Vec<String> {
    if let Some(e) = error.downcast_ref::<io::Error>() {
        if e.kind() == io::ErrorKind::WriteZero {
            return vec!["io".into(), "kind23".into()];
        }
        assert_eq!(e.to_string(), "scripted");
        return vec!["io".into(), "scripted".into()];
    }
    vec!["message".into(), error.to_string()]
}

#[test]
fn frame_writer_matches_the_115_poll_replay() {
    assert_eq!(replay(VECTORS, "written_hex", 115), 20);
}

#[test]
fn frame_writer_matches_the_115_listener_writer_replay() {
    assert_eq!(replay(LISTENER_VECTORS, "written_hex", 116), 20);
}

#[test]
fn frame_writer_matches_the_115_multi_chunk_replay() {
    assert_eq!(replay(CHUNK_VECTORS, "written_frame_prefix", 117), 8);
}

/// `written` names column 7: the accepted bytes in hex, or their length as a
/// prefix of the uncompressed frame (big-endian length, marker 0, payload).
/// `net` keeps the endpoints of concurrently running tests apart.
fn replay(vectors: &str, written: &str, net: u8) -> usize {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(vectors);
    let tsv = std::fs::read_to_string(path).expect("vectors");
    let mut lines = tsv.lines();
    assert_eq!(
        lines.next().unwrap(),
        format!("case\tsize\tport\tseconds\tscript\tpolls\tresult_hex\t{written}\tobserver")
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let mut checked = 0;
    for (index, line) in lines.enumerate() {
        let col: Vec<&str> = line.split('\t').collect();
        let case = col[0];
        let data = payload(col[1].parse().unwrap(), case.len());
        let port: u16 = col[2].parse().unwrap();
        let wait = (!col[3].is_empty()).then(|| Duration::from_secs_f64(col[3].parse().unwrap()));
        let script = Arc::new(Mutex::new(Script::default()));
        // A distinct endpoint per case keeps the shared registry counters apart.
        let ip = Ipv4Addr::new(198, 19, net, index as u8);
        let mut stream = Stream::new(Socket(script.clone()), ip, port);
        let observer = Stream::new((), ip, port);
        let mut polls = Vec::new();
        let mut outcome = None;
        rt.block_on(async {
            let mut frame = pin!(stream.write_frame(&data, wait));
            for (events, elapse) in parse_script(col[4]) {
                if elapse {
                    tokio::time::advance(Duration::from_secs(61)).await;
                }
                {
                    let mut s = script.lock().unwrap();
                    s.events = events.into();
                    s.offered.clear();
                }
                let before = observer.totals(Out).requested;
                let poll = poll_fn(|cx| Poll::Ready(frame.as_mut().poll(cx))).await;
                let s = script.lock().unwrap();
                assert!(
                    s.events.is_empty(),
                    "{case}: poll left scripted writes unconsumed"
                );
                let offered = s
                    .offered
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join("+");
                let requested = observer.totals(Out).requested - before;
                let status = if poll.is_pending() { "P" } else { "R" };
                polls.push(format!("{status}:{offered}:{requested}"));
                if let Poll::Ready(result) = poll {
                    outcome = Some(result);
                    break;
                }
            }
        });
        assert_eq!(polls.join(","), col[5], "{case}: poll sequence");
        let expected: Vec<String> = String::from_utf8(hex(col[6]))
            .unwrap()
            .split('\u{1f}')
            .map(str::to_string)
            .collect();
        let got = match outcome.expect("ready") {
            Ok(()) => vec!["ok".to_string()],
            Err(error) => {
                let mut v = vec!["err".to_string()];
                v.extend(classify(&error));
                v
            }
        };
        assert_eq!(got, expected, "{case}: result");
        let accepted = if written == "written_hex" {
            hex(col[7])
        } else {
            let mut frame = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
            frame.push(0);
            frame.extend_from_slice(&data);
            let prefix: usize = col[7].parse().unwrap();
            assert!(prefix <= frame.len(), "{case}: prefix beyond the frame");
            frame.truncate(prefix);
            frame
        };
        assert!(
            script.lock().unwrap().written == accepted,
            "{case}: bytes accepted by the socket"
        );
        let totals = observer.totals(Out);
        let lz4 = if totals.blocks == 0 {
            String::new()
        } else {
            assert_eq!(totals.blocks, 1, "{case}");
            format!("{}:{}", totals.raw, totals.encoded)
        };
        assert_eq!(lz4, col[8], "{case}: LZ4 counters");
        checked += 1;
    }
    checked
}
