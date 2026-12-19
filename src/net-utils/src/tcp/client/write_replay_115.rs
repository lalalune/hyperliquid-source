//! RE-012 #3911: replay the scripted vectors that the #115 `Client::write`
//! poll 0x5ab2e60 produced under tools/x86_115.py against `Client::write`.
//!
//! Vectors: research/work-items/RE-012-i3911-client-write-replay/vectors.tsv,
//! derived from artifacts/node/115/hl-node (SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//! Each poll gets the same scripted socket results as the native replay. A
//! poll marked `O` first advances the paused clock past the outer deadline
//! only (below the 20 s chunk deadline); `T` advances past both. The test
//! compares the Pending/Ready sequence, the length offered at every
//! poll_write, the requested-byte counter, the accepted bytes, the result
//! (including the disconnected and timeout messages), the LZ4 counters and
//! whether the client dropped its stream.
use super::*;
use crate::Direction;
use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    io,
    net::Ipv4Addr,
    path::PathBuf,
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::AsyncWrite;

const VECTORS: &str = "../../research/work-items/RE-012-i3911-client-write-replay/vectors.tsv";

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

/// Same generator as the writer packet's `payload(n, seed)`.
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

#[derive(Clone, Copy, PartialEq)]
enum Elapse {
    None,
    Outer,
    All,
}

fn parse_script(script: &str) -> Vec<(Vec<Event>, Elapse)> {
    script
        .split('|')
        .map(|chunk| {
            let (elapse, body) = match chunk.as_bytes().first() {
                Some(b'T') => (Elapse::All, &chunk[1..]),
                Some(b'O') => (Elapse::Outer, &chunk[1..]),
                _ => (Elapse::None, chunk),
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
fn client_write_matches_the_115_poll_replay() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(VECTORS);
    let tsv = std::fs::read_to_string(path).expect("vectors.tsv");
    let mut lines = tsv.lines();
    assert_eq!(
        lines.next().unwrap(),
        "case\tsize\tport\tseconds\tdesc\tdisconnected\tscript\tpolls\tresult_hex\twritten_hex\tobserver\tinvalidated"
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
        let seconds: f64 = col[3].parse().unwrap();
        assert!(
            seconds < 20.0,
            "{case}: the outer deadline must precede the chunk deadline"
        );
        let script = Arc::new(Mutex::new(Script::default()));
        // A distinct endpoint per case keeps the shared registry counters apart.
        let ip = Ipv4Addr::new(198, 19, 118, index as u8);
        let mut client = Client {
            stream: (col[5] == "0").then(|| Stream::new(Socket(script.clone()), ip, port)),
            description: col[4].to_string(),
            address: SocketAddr::from((ip, port)),
        };
        let observer = Stream::new((), ip, port);
        let mut polls = Vec::new();
        let mut outcome = None;
        rt.block_on(async {
            let mut write = pin!(client.write(&data, seconds));
            for (events, elapse) in parse_script(col[6]) {
                match elapse {
                    Elapse::None => {}
                    Elapse::Outer => {
                        tokio::time::advance(Duration::from_secs_f64(seconds + 0.001)).await
                    }
                    Elapse::All => tokio::time::advance(Duration::from_secs(61)).await,
                }
                {
                    let mut s = script.lock().unwrap();
                    s.events = events.into();
                    s.offered.clear();
                }
                let before = observer.totals(Direction::Out).requested;
                let poll = poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx))).await;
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
                let requested = observer.totals(Direction::Out).requested - before;
                let status = if poll.is_pending() { "P" } else { "R" };
                polls.push(format!("{status}:{offered}:{requested}"));
                if let Poll::Ready(result) = poll {
                    outcome = Some(result);
                    break;
                }
            }
        });
        assert_eq!(polls.join(","), col[7], "{case}: poll sequence");
        let expected: Vec<String> = String::from_utf8(hex(col[8]))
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
        assert_eq!(
            script.lock().unwrap().written,
            hex(col[9]),
            "{case}: bytes accepted by the socket"
        );
        let totals = observer.totals(Direction::Out);
        let lz4 = if totals.blocks == 0 {
            String::new()
        } else {
            assert_eq!(totals.blocks, 1, "{case}");
            format!("{}:{}", totals.raw, totals.encoded)
        };
        assert_eq!(lz4, col[10], "{case}: LZ4 counters");
        let invalidated = if client.stream.is_none() { "1" } else { "0" };
        assert_eq!(invalidated, col[11], "{case}: stream dropped");
        checked += 1;
    }
    assert_eq!(checked, 10);
}
