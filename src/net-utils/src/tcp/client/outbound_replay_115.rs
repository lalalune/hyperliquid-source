//! RE-012 #3911: replay the scripted vectors that the #115 queued outbound
//! worker 0x5a7f6f0 produced under tools/x86_115.py against
//! `Outbound::send_at`.
//!
//! Vectors: research/work-items/RE-012-i3911-outbound-worker-replay/vectors.tsv,
//! derived from artifacts/node/115/hl-node (SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//! Each case is one ordered script of queue items, connect results and
//! socket results, split into polls. The clock reads that the worker makes
//! while it handles an item return that item's scripted time; a connect
//! result may move it. The connection is scripted, the write is the real
//! `Client::write` over a scripted socket, and a poll marked `T` first
//! advances the paused runtime clock past every write deadline. The test
//! compares, per item: the connect attempts and their seconds, the write
//! seconds, the bytes accepted by the socket, the number of clock reads and
//! call-site checks, the drop count, the failure and cutoff times, whether
//! the worker had connected before, whether it is connected, and whether
//! the item was written; per poll, where the worker waits.
use super::*;
use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    io,
    path::PathBuf,
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::AsyncWrite;

const VECTORS: &str = "../../research/work-items/RE-012-i3911-outbound-worker-replay/vectors.tsv";

#[derive(Debug)]
enum Event {
    Item {
        queued: u64,
        clock: u64,
    },
    Connect {
        outcome: &'static str,
        after: Option<u64>,
    },
    Accept(usize),
    WritePending,
    WriteError,
    Closed,
}

#[derive(Default)]
struct Shared {
    events: VecDeque<Event>,
    clock: u64,
    now: usize,
    arguments: usize,
    connects: Vec<String>,
    writes: Vec<String>,
    written: Vec<u8>,
    waiting: u8,
}

type Handle = Arc<Mutex<Shared>>;

struct Socket(Handle);

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut s = self.0.lock().unwrap();
        match s.events.pop_front() {
            Some(Event::WritePending) => Poll::Pending,
            Some(Event::WriteError) => Poll::Ready(Err(io::Error::other("scripted"))),
            Some(Event::Accept(n)) => {
                let n = n.min(buf.len());
                s.written.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }
            other => panic!("the worker wrote where the native one did {other:?}"),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The connect poll 0x5ab2680 is scripted on the native side too.
struct Scripted {
    client: Client<Socket>,
    shared: Handle,
}

impl Link for Scripted {
    fn is_connected(&self) -> bool {
        self.client.stream.is_some()
    }

    async fn connect(&mut self, seconds: f64) -> Result<()> {
        let shared = self.shared.clone();
        let outcome = poll_fn(|_| {
            let mut s = shared.lock().unwrap();
            s.waiting = 4;
            match s.events.pop_front() {
                Some(Event::Connect { outcome, after }) => {
                    s.connects.push(format!("{seconds}:{outcome}"));
                    if outcome == "p" {
                        return Poll::Pending;
                    }
                    if let Some(ms) = after {
                        s.clock = ms;
                    }
                    Poll::Ready(outcome)
                }
                other => panic!("the worker connected where the native one did {other:?}"),
            }
        })
        .await;
        if outcome == "x" {
            return Err(anyhow::anyhow!("scripted"));
        }
        let SocketAddr::V4(address) = self.client.address else {
            unreachable!()
        };
        self.client.stream = Some(Stream::new(
            Socket(self.shared.clone()),
            *address.ip(),
            address.port(),
        ));
        Ok(())
    }

    async fn write(&mut self, payload: &[u8], seconds: f64) -> Result<()> {
        {
            let mut s = self.shared.lock().unwrap();
            s.writes.push(format!("{seconds}"));
            s.waiting = 5;
        }
        self.client.write(payload, seconds).await
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Polls separated by `|`, each with its events and whether every timer fires.
fn parse_script(script: &str) -> Vec<(Vec<Event>, bool)> {
    script
        .split('|')
        .map(|chunk| {
            let (all, body) = match chunk.as_bytes().first() {
                Some(b'T') => (true, &chunk[1..]),
                Some(b'O') => panic!("an outer-only deadline is not reachable at 20 s"),
                _ => (false, chunk),
            };
            let events = body
                .split(';')
                .filter(|t| !t.is_empty())
                .map(|token| {
                    let (kind, rest) = token.split_at(1);
                    match kind {
                        "q" => {
                            let (_, times) = rest.split_once('@').unwrap();
                            let (queued, clock) = times.split_once('/').unwrap();
                            Event::Item {
                                queued: queued.parse().unwrap(),
                                clock: clock.parse().unwrap(),
                            }
                        }
                        "c" => {
                            let (state, after) = match rest.split_once('@') {
                                Some((state, ms)) => (state, Some(ms.parse().unwrap())),
                                None => (rest, None),
                            };
                            let outcome = match state {
                                "" => "ok",
                                "x" => "x",
                                "p" => "p",
                                _ => panic!("token {token}"),
                            };
                            Event::Connect { outcome, after }
                        }
                        "w" => match rest {
                            "p" => Event::WritePending,
                            "x" => Event::WriteError,
                            n => Event::Accept(n.parse().unwrap()),
                        },
                        "Z" => Event::Closed,
                        _ => panic!("token {token}"),
                    }
                })
                .collect();
            (events, all)
        })
        .collect()
}

fn load(shared: &Handle, polls: &mut std::vec::IntoIter<(Vec<Event>, bool)>) -> Option<bool> {
    polls.next().map(|(events, all)| {
        shared.lock().unwrap().events = events.into();
        all
    })
}

fn ms(base: Instant, at: Option<Instant>) -> String {
    at.map_or("-".into(), |t| {
        t.duration_since(base).as_millis().to_string()
    })
}

fn or_dash(s: String) -> String {
    if s.is_empty() { "-".into() } else { s }
}

#[test]
fn outbound_send_matches_the_115_worker_replay() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(VECTORS);
    let tsv = std::fs::read_to_string(path).expect("vectors.tsv");
    let mut lines = tsv.lines();
    assert_eq!(lines.next().unwrap(), "case\tscript\tpolls\titems");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let mut cases = 0;
    let mut items_checked = 0;
    for (index, line) in lines.enumerate() {
        let col: Vec<&str> = line.split('\t').collect();
        let case = col[0];
        let native: Vec<Vec<&str>> = col[3]
            .split(';')
            .filter(|s| !s.is_empty())
            .map(|item| item.split(' ').collect())
            .collect();
        let mut payloads = native.iter().map(|f| hex(f[0]));
        let shared: Handle = Arc::default();
        // A distinct endpoint per case keeps the shared registry counters apart.
        // write_replay_115 runs in the same process on 198.19.118.x:4001.
        let address = SocketAddr::from((Ipv4Addr::new(198, 19, 116, index as u8), 4001));
        let mut worker = Outbound {
            client: Scripted {
                client: Client {
                    stream: None,
                    description: "consensus 192.0.2.9:4001".into(),
                    address,
                },
                shared: shared.clone(),
            },
            failed_at: None,
            reject_before: None,
            connected_before: false,
            dropped: 0,
        };
        let base = Instant::now() + Duration::from_secs(1000);
        let mut statuses = Vec::new();
        let mut got = Vec::new();
        let mut polls = parse_script(col[1]).into_iter();
        rt.block_on(async {
            let mut all = load(&shared, &mut polls).expect("one poll");
            loop {
                if all {
                    tokio::time::advance(Duration::from_secs(61)).await;
                    all = false;
                }
                let front = shared.lock().unwrap().events.pop_front();
                match front {
                    Some(Event::Item { queued, clock }) => {
                        {
                            let mut s = shared.lock().unwrap();
                            *s = Shared {
                                events: std::mem::take(&mut s.events),
                                clock,
                                ..Shared::default()
                            };
                        }
                        let payload = payloads.next().expect("native item");
                        let reads = shared.clone();
                        let checks = shared.clone();
                        let sent = {
                            let mut send = pin!(worker.send_at(
                                base + Duration::from_millis(queued),
                                &payload,
                                move || {
                                    let mut s = reads.lock().unwrap();
                                    s.now += 1;
                                    base + Duration::from_millis(s.clock)
                                },
                                move || {
                                    checks.lock().unwrap().arguments += 1;
                                    ""
                                },
                            ));
                            loop {
                                let poll = poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx))).await;
                                if let Poll::Ready(sent) = poll {
                                    break sent;
                                }
                                let waiting = {
                                    let s = shared.lock().unwrap();
                                    assert!(
                                        s.events.is_empty(),
                                        "{case}: poll left scripted events"
                                    );
                                    s.waiting
                                };
                                statuses.push(format!("P{waiting}"));
                                all = load(&shared, &mut polls).expect("a pending item resumes");
                                if all {
                                    tokio::time::advance(Duration::from_secs(61)).await;
                                    all = false;
                                }
                            }
                        };
                        let s = shared.lock().unwrap();
                        got.push(vec![
                            to_hex(&payload),
                            queued.to_string(),
                            clock.to_string(),
                            or_dash(s.connects.join("/")),
                            or_dash(s.writes.join("/")),
                            or_dash(to_hex(&s.written)),
                            s.now.to_string(),
                            s.arguments.to_string(),
                            worker.dropped.to_string(),
                            ms(base, worker.failed_at),
                            ms(base, worker.reject_before),
                            u8::from(worker.connected_before).to_string(),
                            u8::from(worker.client.client.stream.is_some()).to_string(),
                            u8::from(sent).to_string(),
                        ]);
                    }
                    Some(Event::Closed) => {
                        statuses.push("R1".to_string());
                        break;
                    }
                    None => {
                        statuses.push("P3".to_string());
                        match load(&shared, &mut polls) {
                            Some(next) => all = next,
                            None => break,
                        }
                    }
                    Some(other) => panic!("{case}: the native worker used {other:?} here"),
                }
            }
        });
        assert!(polls.next().is_none(), "{case}: unused polls");
        assert_eq!(statuses.join(","), col[2], "{case}: polls");
        assert_eq!(got.len(), native.len(), "{case}: items");
        for (i, (g, n)) in got.iter().zip(&native).enumerate() {
            assert_eq!(g, n, "{case}: item {i}");
        }
        items_checked += got.len();
        cases += 1;
    }
    assert_eq!((cases, items_checked), (19, 34));
}
