//! RE-012 #3911: replay the scripted vectors that the #115 validator RPC
//! exchange 0x59f73d0 produced under tools/x86_115.py against the connected
//! half of `Client::exchange` (`Client::request`: `write` then
//! `read_response_with_alert`).
//!
//! Vectors: research/work-items/RE-012-i3911-client-read-replay/vectors.tsv,
//! derived from artifacts/node/115/hl-node (SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//! Rows whose script starts by connecting (`c;`) are replayed with the same
//! per-poll socket results and the same decode outcome. A poll marked `R`
//! first advances the paused clock past the 6.0 s read deadline only, `W`
//! past the 2.0 s write deadline only, and `T` past every deadline. Rows that
//! end before the client exists, wait on the connect poll, or end on the
//! exchange's own 3.0 s deadline belong to the consensus caller and are
//! skipped. The test compares the Pending/Ready sequence, the lengths offered
//! to poll_write and poll_read, both requested-byte counters, the result, the
//! bytes accepted by the socket, the decoder's inputs, the log lines, the LZ4
//! counters and whether the client dropped its stream.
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
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const VECTORS: &str = "../../research/work-items/RE-012-i3911-client-read-replay/vectors.tsv";
const REQUEST: &[u8] = b"req!";

enum Event {
    Accept(usize),
    WritePending,
    WriteError,
    Data(Vec<u8>),
    ReadPending,
    Eof,
    ReadError,
}

#[derive(Default)]
struct Script {
    events: VecDeque<Event>,
    offered: Vec<usize>,
    remaining: Vec<usize>,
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
            Event::WritePending => Poll::Pending,
            Event::WriteError => Poll::Ready(Err(io::Error::other("scripted"))),
            Event::Accept(n) => {
                let n = n.min(buf.len());
                script.written.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }
            _ => panic!("the native exchange read where this one writes"),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut script = self.0.lock().unwrap();
        script.remaining.push(buf.remaining());
        match script.events.pop_front().expect("script exhausted") {
            Event::ReadPending => Poll::Pending,
            Event::Eof => Poll::Ready(Ok(())),
            Event::ReadError => Poll::Ready(Err(io::Error::other("scripted"))),
            Event::Data(data) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    script.events.push_front(Event::Data(data[n..].to_vec()));
                }
                Poll::Ready(Ok(()))
            }
            _ => panic!("the native exchange wrote where this one reads"),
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

#[derive(Clone, Copy, PartialEq)]
enum Elapse {
    None,
    Read,
    Write,
    All,
}

/// Socket events, then whether the decoder accepts the body.
fn parse_script(script: &str) -> (Vec<(Vec<Event>, Elapse)>, Option<bool>) {
    let mut decode = None;
    let polls = script
        .split('|')
        .map(|chunk| {
            let (elapse, body) = match chunk.as_bytes().first() {
                Some(b'T') => (Elapse::All, &chunk[1..]),
                Some(b'R') => (Elapse::Read, &chunk[1..]),
                Some(b'W') => (Elapse::Write, &chunk[1..]),
                Some(b'X') => panic!("the exchange deadline belongs to the caller"),
                _ => (Elapse::None, chunk),
            };
            let mut events = Vec::new();
            for token in body.split(';').filter(|t| !t.is_empty()) {
                let (kind, rest) = token.split_at(1);
                match (kind, rest) {
                    ("c", "") => {}
                    ("w", "p") => events.push(Event::WritePending),
                    ("w", "x") => events.push(Event::WriteError),
                    ("w", n) => events.push(Event::Accept(n.parse().unwrap())),
                    ("r", "p") => events.push(Event::ReadPending),
                    ("r", "x") => events.push(Event::ReadError),
                    ("r", "e") => events.push(Event::Eof),
                    ("r", data) => events.push(Event::Data(hex(data))),
                    ("D", "") => decode = Some(true),
                    ("D", "x") => decode = Some(false),
                    _ => panic!("token {token}"),
                }
            }
            (events, elapse)
        })
        .collect();
    (polls, decode)
}

fn classify(error: &anyhow::Error) -> Vec<String> {
    if let Some(e) = error.downcast_ref::<io::Error>() {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            return vec!["io".into(), "37".into(), e.to_string()];
        }
        assert_eq!(e.to_string(), "scripted");
        return vec!["io".into(), "scripted".into()];
    }
    if error.to_string() == "scripted decode" {
        return vec!["decode".into(), "scripted".into()];
    }
    vec!["message".into(), error.to_string()]
}

#[test]
fn client_request_matches_the_115_exchange_replay() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(VECTORS);
    let tsv = std::fs::read_to_string(path).expect("vectors.tsv");
    let mut lines = tsv.lines();
    assert_eq!(
        lines.next().unwrap(),
        "case\tip\tscript\tpolls\tresult_hex\twritten_hex\tdecoded\tdesc_hex\talerts_hex\tobserver\tinvalidated"
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let (mut checked, mut skipped) = (0, 0);
    for (index, line) in lines.enumerate() {
        let col: Vec<&str> = line.split('\t').collect();
        let case = col[0];
        if !col[2].starts_with("c;") || col[2].contains("|X") {
            skipped += 1;
            continue;
        }
        let (script_polls, decode_ok) = parse_script(col[2]);
        let script = Arc::new(Mutex::new(Script::default()));
        // A distinct endpoint per case keeps the shared registry counters apart.
        let ip = Ipv4Addr::new(198, 19, 117, index as u8);
        let port = 4004;
        let description = text(col[7]);
        let mut client = Client {
            stream: Some(Stream::new(Socket(script.clone()), ip, port)),
            description: description.clone(),
            address: SocketAddr::from((ip, port)),
        };
        let observer = Stream::new((), ip, port);
        let mut alerts = Vec::new();
        let mut decoded = None;
        let mut polls = Vec::new();
        let mut outcome = None;
        rt.block_on(async {
            let mut exchange = pin!(client.request(
                || Ok(REQUEST.to_vec()),
                |args| alerts.push(args.to_string()),
                |bytes, limit, mode, desc| {
                    decoded = Some(format!("{}:{limit}:{}", to_hex(bytes), u8::from(mode)));
                    assert_eq!(desc, description, "{case}: decode description");
                    if decode_ok.expect("decode outcome scripted") {
                        Ok(())
                    } else {
                        Err(anyhow::anyhow!("scripted decode"))
                    }
                },
            ));
            for (events, elapse) in script_polls {
                match elapse {
                    Elapse::None => {}
                    Elapse::Read => tokio::time::advance(Duration::from_secs_f64(6.001)).await,
                    Elapse::Write => tokio::time::advance(Duration::from_secs_f64(2.001)).await,
                    Elapse::All => tokio::time::advance(Duration::from_secs(61)).await,
                }
                {
                    let mut s = script.lock().unwrap();
                    s.events = events.into();
                    s.offered.clear();
                    s.remaining.clear();
                }
                let before = (
                    observer.totals(Direction::Out).requested,
                    observer.totals(Direction::In).requested,
                );
                let poll = poll_fn(|cx| Poll::Ready(exchange.as_mut().poll(cx))).await;
                let s = script.lock().unwrap();
                assert!(s.events.is_empty(), "{case}: poll left scripted events");
                let join = |v: &[usize]| {
                    v.iter()
                        .map(usize::to_string)
                        .collect::<Vec<_>>()
                        .join("+")
                };
                let status = if poll.is_pending() { "P" } else { "R" };
                polls.push(format!(
                    "{status}:{}:{}:{}:{}",
                    join(&s.offered),
                    join(&s.remaining),
                    observer.totals(Direction::Out).requested - before.0,
                    observer.totals(Direction::In).requested - before.1,
                ));
                if let Poll::Ready(result) = poll {
                    outcome = Some(result);
                    break;
                }
            }
        });
        assert_eq!(polls.join(","), col[3], "{case}: poll sequence");
        let expected: Vec<String> = text(col[4]).split('\u{1f}').map(str::to_string).collect();
        let got = match outcome.expect("ready") {
            // The native run stops where the consensus caller receives the
            // decoder's value; the scripted decoder returns the same marker.
            Ok(()) => vec!["ok", "0x10", "0x5151", "0x2020"]
                .into_iter()
                .map(String::from)
                .collect(),
            Err(error) => {
                let mut v = vec!["err".to_string()];
                v.extend(classify(&error));
                v
            }
        };
        assert_eq!(got, expected, "{case}: result");
        assert_eq!(
            script.lock().unwrap().written,
            hex(col[5]),
            "{case}: bytes accepted by the socket"
        );
        assert_eq!(decoded.unwrap_or_default(), col[6], "{case}: decoder inputs");
        let native_alerts: Vec<String> = if col[8].is_empty() {
            Vec::new()
        } else {
            text(col[8]).split('\u{1e}').map(str::to_string).collect()
        };
        assert_eq!(alerts, native_alerts, "{case}: log lines");
        let mut lz4 = Vec::new();
        for direction in [Direction::Out, Direction::In] {
            let totals = observer.totals(direction);
            if totals.blocks != 0 {
                assert_eq!(totals.blocks, 1, "{case}");
                lz4.push(format!("{}:{}", totals.raw, totals.encoded));
            }
        }
        assert_eq!(lz4.join("|"), col[9], "{case}: LZ4 counters");
        let invalidated = if client.stream.is_none() { "1" } else { "0" };
        assert_eq!(invalidated, col[10], "{case}: stream dropped");
        checked += 1;
    }
    assert_eq!((checked, skipped), (13, 4));
}
