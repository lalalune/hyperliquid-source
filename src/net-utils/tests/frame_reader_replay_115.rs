//! RE-012 #3911: replay the scripted poll_read vectors that the two #115
//! frame-read polls (RPC 0x5ab4390, listener 0x2b788e0) produced under
//! tools/x86_115.py against `Stream::read_bytes`.
//!
//! Vectors: research/work-items/RE-012-i3911-frame-reader-replay/vectors.tsv,
//! derived from artifacts/node/115/hl-node (SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//! Each poll gets the same scripted socket results as the native replay. The
//! test compares the Pending/Ready sequence, the remaining ReadBuf size at
//! every poll_read call, the requested-byte counter after every poll, the
//! final bytes or error, the critical alert text and the LZ4 counters.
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

use net_utils::Direction::In;
use net_utils::lz4::Lz4Error;
use net_utils::tcp::asynchronous::Stream;
use node115_lz4_decode::DecodeError;
use tokio::io::{AsyncRead, ReadBuf};

const VECTORS: &str = "../../research/work-items/RE-012-i3911-frame-reader-replay/vectors.tsv";

enum Event {
    Data(Vec<u8>),
    Pending,
    Eof,
    Error,
}

#[derive(Default)]
struct Script {
    events: VecDeque<Event>,
    remaining: Vec<usize>,
}

#[derive(Clone)]
struct Socket(Arc<Mutex<Script>>);

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut script = self.0.lock().unwrap();
        script.remaining.push(buf.remaining());
        match script.events.pop_front().expect("script exhausted") {
            Event::Pending => Poll::Pending,
            Event::Eof => Poll::Ready(Ok(())),
            Event::Error => Poll::Ready(Err(io::Error::other("scripted"))),
            Event::Data(data) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    script.events.push_front(Event::Data(data[n..].to_vec()));
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn text(s: &str) -> String {
    String::from_utf8(hex(s)).unwrap()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
                    "e" => Event::Eof,
                    "x" => Event::Error,
                    data => Event::Data(hex(data)),
                })
                .collect();
            (events, elapse)
        })
        .collect()
}

fn classify(error: &anyhow::Error) -> Vec<String> {
    if let Some(e) = error.downcast_ref::<io::Error>() {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            return vec!["io".into(), "kind37".into(), e.to_string()];
        }
        assert_eq!(e.to_string(), "scripted");
        return vec!["io".into(), "scripted".into(), String::new()];
    }
    if let Some(e) = error.downcast_ref::<Lz4Error>() {
        return match e {
            Lz4Error::Decode(DecodeError::Header) => {
                vec!["lz4".into(), "Header".into(), String::new()]
            }
            Lz4Error::Decode(DecodeError::Limit) => {
                vec!["lz4".into(), "Limit".into(), String::new()]
            }
            Lz4Error::Decode(_) => vec!["lz4".into(), "Decompress".into()],
            other => panic!("unexpected LZ4 error {other:?}"),
        };
    }
    vec!["message".into(), error.to_string(), String::new()]
}

#[test]
fn frame_readers_match_the_115_poll_replay() {
    compare_polls(VECTORS, 62, 41_150);
}

#[test]
fn terminal_read_beats_elapsed_timer_after_suspension() {
    compare_polls(
        "../../research/work-items/RE-012-i3911-frame-reader-replay/terminal-race/vectors.tsv",
        18,
        41_151,
    );
}

fn compare_polls(vectors: &str, count: usize, port: u16) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(vectors);
    let tsv = std::fs::read_to_string(path).expect("vectors.tsv");
    let mut lines = tsv.lines();
    assert_eq!(
        lines.next().unwrap(),
        "reader\tcase\ttime_header\tdesc_hex\tlimit\tscript\tpolls\tresult_hex\talerts_hex\tobserver"
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let mut checked = 0;
    for (index, line) in lines.enumerate() {
        let mut row: Vec<&str> = line.split('\t').collect();
        // The race packet omits empty trailing alert and observer fields.
        assert!((8..=10).contains(&row.len()));
        row.resize(10, "");
        assert!(row[0] == "rpc" || row[0] == "listener");
        let col = &row[1..];
        let (case, time_header, desc, limit) = (
            col[0],
            col[1] == "1",
            text(col[2]),
            col[3].parse::<u64>().unwrap(),
        );
        let script = Arc::new(Mutex::new(Script::default()));
        // A distinct endpoint per case keeps the shared registry counters apart.
        let ip = Ipv4Addr::new(198, 18, 115, index as u8);
        let mut stream = Stream::new(Socket(script.clone()), ip, port);
        let observer = Stream::new((), ip, port);
        let mut alerts = Vec::new();
        let mut polls = Vec::new();
        let mut outcome = None;
        rt.block_on(async {
            let mut frame = pin!(stream.read_bytes(time_header, &desc, limit, |args| {
                alerts.push(args.to_string())
            }));
            for (events, elapse) in parse_script(col[4]) {
                if elapse {
                    tokio::time::advance(Duration::from_secs(61)).await;
                }
                {
                    let mut s = script.lock().unwrap();
                    s.events = events.into();
                    s.remaining.clear();
                }
                let before = observer.totals(In).requested;
                let poll = poll_fn(|cx| Poll::Ready(frame.as_mut().poll(cx))).await;
                let s = script.lock().unwrap();
                assert!(
                    s.events.is_empty(),
                    "{case}: poll left scripted reads unconsumed"
                );
                let reads = s
                    .remaining
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join("+");
                let requested = observer.totals(In).requested - before;
                let status = if poll.is_pending() { "P" } else { "R" };
                polls.push((status, reads, requested));
                if let Poll::Ready(result) = poll {
                    outcome = Some(result);
                    break;
                }
            }
        });
        // Native state bytes are not part of the Rust future's observable surface.
        let native: Vec<(&str, String, u64)> = col[5]
            .split(',')
            .map(|p| {
                let parts: Vec<&str> = p.split(':').collect();
                (
                    &parts[0][..1],
                    parts[1].to_string(),
                    parts[2].parse().unwrap(),
                )
            })
            .collect();
        let ours: Vec<(&str, String, u64)> =
            polls.iter().map(|(s, r, q)| (*s, r.clone(), *q)).collect();
        assert_eq!(ours, native, "{case}: poll sequence");
        let expected: Vec<String> = text(col[6]).split('\u{1f}').map(str::to_string).collect();
        let got = match outcome.expect("ready") {
            Ok(bytes) => vec!["ok".to_string(), to_hex(&bytes)],
            Err(error) => {
                let mut v = vec!["err".to_string()];
                v.extend(classify(&error));
                v
            }
        };
        if got[..] == ["err", "lz4", "Decompress"] {
            assert_eq!(&expected[..3], &got[..], "{case}: result");
        } else {
            assert_eq!(got, expected, "{case}: result");
        }
        let native_alerts: Vec<String> = if col[7].is_empty() {
            Vec::new()
        } else {
            text(col[7]).split('\u{1e}').map(str::to_string).collect()
        };
        assert_eq!(alerts, native_alerts, "{case}: critical alerts");
        let totals = observer.totals(In);
        let lz4 = if totals.blocks == 0 {
            String::new()
        } else {
            assert_eq!(totals.blocks, 1, "{case}");
            format!("{}:{}", totals.raw, totals.encoded)
        };
        assert_eq!(lz4, col[8], "{case}: LZ4 counters");
        checked += 1;
    }
    assert_eq!(checked, count);
}

#[test]
fn cancelling_owned_rpc_read_releases_socket_and_preserves_charges() {
    // Exchange poll 0x5a6b78c, outer drop 0x5a44990. The mock socket's
    // final Arc release is our observable boundary for the stream drop.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    for (id, prefix, reads, charged) in [
        (1, "00", vec![5, 4], 5),
        (2, "000000090061", vec![5, 9, 8], 14),
        (3, "000000090161", vec![5, 9, 8], 14),
    ] {
        let ip = Ipv4Addr::new(198, 18, 115, id);
        let script = Arc::new(Mutex::new(Script {
            events: [Event::Data(hex(prefix)), Event::Pending].into(),
            ..Default::default()
        }));
        let observer = Stream::new((), ip, 41_152);
        let mut stream = Stream::new(Socket(script.clone()), ip, 41_152);
        rt.block_on(async {
            let mut exchange = Box::pin(async move {
                let desc = String::from("cancel");
                stream.read_bytes(true, &desc, 9, |_| panic!("alert")).await
            });
            let result = poll_fn(|cx| Poll::Ready(exchange.as_mut().poll(cx))).await;
            assert!(result.is_pending());
            assert_eq!(Arc::strong_count(&script), 2);
            assert_eq!(observer.totals(In).requested, charged);
            drop(exchange);
            assert_eq!(Arc::strong_count(&script), 1);
            tokio::time::advance(Duration::from_secs(61)).await;
        });
        let socket = script.lock().unwrap();
        assert!(socket.events.is_empty());
        assert_eq!(socket.remaining, reads);
        let totals = observer.totals(In);
        assert_eq!(totals.requested, charged);
        assert_eq!(totals.blocks, 0);
    }
}
