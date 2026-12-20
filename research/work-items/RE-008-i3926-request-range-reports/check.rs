//! Request reports, real book observations and short sinks.
use base::records::Liner;
use chrono::NaiveDateTime;
use node::diag::*;
use serde::Serialize;
use std::{
    fmt::Write as _,
    fs,
    hint::black_box,
    io::{self, Write},
    mem::{offset_of, size_of},
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn opaque(_: *const u8) {
    panic!("unexpected sampler path")
}

const REQUEST: &str = "Making request";
const PRUNED: &str = "Pruned rpc request throttle";
const PHASES: [&str; 6] = [
    "CertifiedTwoChain",
    "CommitTx",
    "CommitBlock",
    "VoteTx",
    "VoteBlock",
    "Propose",
];
const TIME: &str = "2026-12-16T00:12:57";
fn now() -> NaiveDateTime {
    TIME.parse().unwrap()
}
fn sink(n: &str) -> Liner {
    assert!(!std::path::Path::new(n).exists());
    Liner::new(n.into())
}
fn hex(bytes: &[u8]) -> String {
    let mut s = String::from("0x");
    for b in bytes {
        write!(&mut s, "{b:02x}").unwrap();
    }
    s
}
fn decode<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

fn reasons(data: &str) -> Reasons {
    use Reason::*;
    Reasons(
        data.bytes()
            .map(|b| match b {
                b'0' => CertifiedTwoChain,
                b'1' => CommitTx,
                b'2' => CommitBlock,
                b'3' => VoteTx,
                b'4' => VoteBlock,
                b'5' => Propose,
                _ => panic!("unknown phase"),
            })
            .collect(),
    )
}

fn query(word: u64, hash: [u8; 32]) -> Query {
    Query {
        after_round: Round(word),
        until_block_hash: Wide(hash),
    }
}

fn range(q: &Query) -> String {
    format!(
        r#"{{"after_round":{},"until_block_hash":"{}"}}"#,
        q.after_round.0,
        hex(&q.until_block_hash.0)
    )
}

#[test]
fn layout() {
    retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());

    type A = (&'static str, &'static Query, &'static Reasons);
    type P = (&'static str, u64, u64, &'static Vec<Query>);
    assert_eq!(size_of::<Query>(), 40);
    assert_eq!(offset_of!(Query, after_round), 32);
    assert_eq!(offset_of!(Query, until_block_hash), 0);
    assert_eq!(size_of::<Reason>(), 1);
    assert_eq!(size_of::<Reasons>(), 24);
    assert_eq!(size_of::<Stamp>(), 12);
    assert_eq!(offset_of!((Stamp, Request<'static>), 1), 16);
    assert_eq!(offset_of!((Stamp, Cleared<'static>), 1), 16);
    assert_eq!(
        [offset_of!(A, 0), offset_of!(A, 1), offset_of!(A, 2)],
        [0, 16, 24]
    );
    assert_eq!(
        [
            offset_of!(P, 0),
            offset_of!(P, 1),
            offset_of!(P, 2),
            offset_of!(P, 3)
        ],
        [0, 16, 24, 32]
    );
    for (i, reason) in reasons("5432105").0.into_iter().enumerate() {
        assert_eq!(reason as usize, i);
    }
}

#[test]
fn recorded() {
    let data = fs::read_to_string("observed.tsv").unwrap();
    let mut out = sink("recorded.jsonl");
    let mut expected = String::new();
    let mut counts = [0, 0];
    for row in data.lines() {
        let cols: Vec<_> = row.split('\t').collect();
        match cols.as_slice() {
            ["A", word, hash, phases] => {
                let q = query(word.parse().unwrap(), decode(hash));
                let set = reasons(phases);
                let labels = phases
                    .bytes()
                    .map(|n| format!("\"{}\"", PHASES[(n - b'0') as usize]))
                    .collect::<Vec<_>>();
                request_at(&mut out, now(), Request((REQUEST, &q, &set)));
                writeln!(
                    expected,
                    r#"["{TIME}",["{REQUEST}",{},[{}]]]"#,
                    range(&q),
                    labels.join(",")
                )
                .unwrap();
                counts[0] += 1;
            }
            ["P", before, after, items] => {
                let mut queries = vec![];
                if *items != "-" {
                    for pair in items.split(',') {
                        let (word, hash) = pair.split_once('/').unwrap();
                        queries.push(query(word.parse().unwrap(), decode(hash)));
                    }
                }
                cleared_at(
                    &mut out,
                    now(),
                    Cleared((
                        PRUNED,
                        before.parse().unwrap(),
                        after.parse().unwrap(),
                        &queries,
                    )),
                );
                let texts = queries.iter().map(range).collect::<Vec<_>>();
                writeln!(
                    expected,
                    r#"["{TIME}",["{PRUNED}",{before},{after},[{}]]]"#,
                    texts.join(",")
                )
                .unwrap();
                counts[1] += 1;
            }
            _ => panic!("bad observer input"),
        }
    }
    drop(out);
    assert_eq!(counts, [126, 257]);
    check("recorded.jsonl", expected, 383);
}

fn check(name: &str, expected: String, count: usize) {
    let body = fs::read(name).unwrap();
    assert_eq!(body.len(), expected.len());
    assert_eq!(
        body.iter().zip(expected.bytes()).position(|(&x, y)| x != y),
        None
    );
    assert_eq!(body.iter().filter(|&&b| b == 10).count(), count);
    println!("{count} rows {name} {} bytes", body.len());
}

#[test]
fn boundaries() {
    let mut out = sink("boundaries.jsonl");
    let mut expected = String::new();
    let mut count = 0;
    // The empty reason set is a serializer control. A real send has a reason.
    for mask in 0..64 {
        let tags = (0..6)
            .rev()
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| char::from(b'0' + i))
            .collect::<String>();
        let set = reasons(&tags);
        let q = query(u64::MAX, [mask; 32]);
        let labels = PHASES
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, p)| format!("\"{p}\""))
            .collect::<Vec<_>>();
        request_at(&mut out, now(), Request((REQUEST, &q, &set)));
        writeln!(
            expected,
            r#"["{TIME}",["{REQUEST}",{},[{}]]]"#,
            range(&q),
            labels.join(",")
        )
        .unwrap();
        count += 1;
    }
    for len in [0, 1, 2, 3, 11, 12, 32, 128, 129, 257, 1024] {
        let queries = (0..len)
            .map(|i| query(i, std::array::from_fn(|j| (i + 13 * j as u64) as u8)))
            .collect::<Vec<_>>();
        let items = queries.iter().map(range).collect::<Vec<_>>();
        let before = u64::MAX;
        let after = before - len;
        cleared_at(&mut out, now(), Cleared((PRUNED, before, after, &queries)));
        writeln!(
            expected,
            r#"["{TIME}",["{PRUNED}",{before},{after},[{}]]]"#,
            items.join(",")
        )
        .unwrap();
        count += 1;
    }
    drop(out);
    check("boundaries.jsonl", expected, count);
}

struct Short(Vec<u8>, usize);
impl Write for Short {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = (self.1 - self.0.len()).min(bytes.len());
        if n == 0 && !bytes.is_empty() {
            return Err(io::Error::other("full"));
        }
        self.0.extend_from_slice(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn cuts<T: Serialize, R: Serialize>(row: &R, ordinary: &T) -> usize {
    let want = serde_json::to_vec(ordinary).unwrap();
    assert_eq!(serde_json::to_vec(row).unwrap(), want);
    assert_eq!(
        serde_json::to_string_pretty(row).unwrap(),
        serde_json::to_string_pretty(ordinary).unwrap()
    );
    for limit in 0..=want.len() {
        let mut out = Short(buffer(limit), limit);
        let status = serde_json::to_writer(&mut out, row);
        assert_eq!(out.0, &want[..limit]);
        if limit == want.len() {
            status.unwrap()
        } else {
            assert!(status.unwrap_err().is_io());
        }
    }
    want.len() + 1
}

#[test]
fn fallible_sinks() {
    let label = "quote\"control\tλ\n\\\0";
    let mut count = 0;
    let q = query(1 << 32, [0xa1; 32]);
    for tags in ["", "0", "03", "54321015"] {
        let phases = reasons(tags);
        let row = Request((label, &q, &phases));
        count += cuts(&row, &(label, &q, &phases.0));
    }
    let mut items = Vec::new();
    for i in [0, 1, u64::MAX] {
        let row = Cleared((label, u64::MAX, 0, &items));
        count += cuts(&row, &row.0);
        items.push(query(i, [i as u8; 32]));
    }
    println!("{count} compact output limits");
}
