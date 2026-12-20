//! Commit records from the consensus replay, boundary lists and short sinks.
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

const PRUNE: &str = "dropping blocks";
const HEAD: &str = "committed";
const BLOCKS: &str = "block hashes";
const TXS: &str = "tx hashes";
const SIZES: &str = "committed block sizes";
const EXPIRE: &str = "dropping txs";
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

#[test]
fn layout() {
    type P = (&'static str, Vec<BlockHash>);
    type C = (
        &'static str,
        &'static str,
        Vec<BlockHash>,
        &'static str,
        &'static Vec<ConsensusTxHash>,
    );
    type S = (&'static str, &'static Vec<(Key, BlockBytesWeight)>);
    type E = (&'static str, Vec<(Stamp, Key)>);
    assert_eq!(size_of::<Stamp>(), 12);
    assert_eq!(size_of::<BlockHash>(), 32);
    assert_eq!(size_of::<ConsensusTxHash>(), 32);
    assert_eq!(size_of::<(Stamp, Key)>(), 44);
    assert_eq!(size_of::<(Key, BlockBytesWeight)>(), 48);
    assert_eq!(offset_of!((Stamp, Key), 1), 12);
    assert_eq!(offset_of!((Key, BlockBytesWeight), 1), 32);
    assert_eq!(
        (
            offset_of!(BlockBytesWeight, n_bytes),
            offset_of!(BlockBytesWeight, weight)
        ),
        (0, 8)
    );
    assert_eq!(
        (offset_of!(P, 1), offset_of!(S, 1), offset_of!(E, 1)),
        (16, 16, 16)
    );
    assert_eq!(
        (
            offset_of!(C, 0),
            offset_of!(C, 1),
            offset_of!(C, 2),
            offset_of!(C, 3),
            offset_of!(C, 4)
        ),
        (24, 40, 0, 56, 72)
    );
    assert_eq!(offset_of!((Stamp, Prune), 1), 16);
    assert_eq!(offset_of!((Stamp, Commit<'static>), 1), 16);
    assert_eq!(offset_of!((Stamp, Sizes<'static>), 1), 16);
    assert_eq!(offset_of!((Stamp, Expired), 1), 16);
    retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}

fn named(text: &str) -> [u8; 32] {
    decode(text.split_once('=').unwrap().1)
}

#[test]
fn observed_commits() {
    let mut out = sink("recorded.jsonl");
    let mut counts = [0; 4];
    for record in fs::read_to_string("observed.tsv").unwrap().lines() {
        let cells: Vec<_> = record.split('\t').collect();
        match cells[1] {
            "commit" => {
                let blocks = cells[2]
                    .split(',')
                    .map(|k| BlockHash(Wide(named(k))))
                    .collect();
                let txs = cells[3]
                    .split(',')
                    .filter(|k| *k != "-")
                    .map(|k| ConsensusTxHash(Wide(named(k))))
                    .collect();
                commit_at(&mut out, now(), Commit((HEAD, BLOCKS, blocks, TXS, &txs)));
                counts[0] += 1;
            }
            "sizes" => {
                let rows = cells[2..]
                    .iter()
                    .map(|row| {
                        let fields: Vec<_> = row.split(':').collect();
                        (
                            Key(named(fields[0])),
                            BlockBytesWeight {
                                n_bytes: fields[1].parse().unwrap(),
                                weight: fields[2].parse().unwrap(),
                            },
                        )
                    })
                    .collect();
                sizes_at(&mut out, now(), Sizes((SIZES, &rows)));
                counts[1] += 1;
            }
            "prune" => {
                let keys = cells[2..]
                    .iter()
                    .map(|k| BlockHash(Wide(named(k))))
                    .collect();
                prune_at(&mut out, now(), Prune((PRUNE, keys)));
                counts[2] += 1;
            }
            "expired" => {
                let rows = cells[2..]
                    .iter()
                    .map(|row| {
                        let fields: Vec<_> = row.split(':').collect();
                        let date = fields[1].parse::<u32>().unwrap();
                        let day =
                            chrono::NaiveDate::from_yo_opt((date >> 13) as i32, (date >> 4) & 511)
                                .unwrap();
                        let time = chrono::NaiveTime::from_num_seconds_from_midnight_opt(
                            fields[2].parse().unwrap(),
                            fields[3].parse().unwrap(),
                        )
                        .unwrap();
                        (Stamp(day.and_time(time)), Key(named(fields[0])))
                    })
                    .collect();
                expired_at(&mut out, now(), Expired((EXPIRE, rows)));
                counts[3] += 1;
            }
            _ => panic!("unexpected observer row"),
        }
    }
    drop(out);
    assert_eq!(counts, [9, 9, 9, 2]);
    let bytes = fs::read("recorded.jsonl").unwrap();
    println!("{counts:?} reports, {} bytes", bytes.len());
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

fn bytes(i: usize) -> [u8; 32] {
    std::array::from_fn(|j| (i as u8).wrapping_add(31 * (j as u8 % 8)))
}

#[test]
fn list_boundaries() {
    let mut out = sink("boundaries.jsonl");
    let mut expected = String::new();
    let lengths = [0, 1, 2, 3, 7, 31, 32, 63, 64, 127, 128, 255, 256, 1024];
    for (j, n) in lengths.into_iter().enumerate() {
        let blocks: Vec<_> = (0..n).map(|i| bytes(i)).collect();
        let labels = blocks
            .iter()
            .map(|k| format!("\"{}\"", hex(k)))
            .collect::<Vec<_>>()
            .join(",");
        let transaction_count = lengths[(j + 3) % lengths.len()];
        let transactions: Vec<_> = (0..transaction_count)
            .rev()
            .map(|i| ConsensusTxHash(Wide(bytes(i))))
            .collect();
        let txs = transactions
            .iter()
            .map(|h| format!("\"{}\"", hex(&h.0 .0)))
            .collect::<Vec<_>>()
            .join(",");
        let as_hashes = || blocks.iter().map(|k| BlockHash(Wide(*k))).collect();
        prune_at(&mut out, now(), Prune((PRUNE, as_hashes())));
        writeln!(expected, r#"["{TIME}",["{PRUNE}",[{labels}]]]"#).unwrap();
        commit_at(
            &mut out,
            now(),
            Commit((HEAD, BLOCKS, as_hashes(), TXS, &transactions)),
        );
        writeln!(
            expected,
            r#"["{TIME}",["{HEAD}","{BLOCKS}",[{labels}],"{TXS}",[{txs}]]]"#
        )
        .unwrap();
        let mut pairs = Vec::new();
        let mut expired = Vec::new();
        let mut sizes = Vec::new();
        let mut ages = Vec::new();
        for (i, key) in blocks.iter().enumerate() {
            let n_bytes = [0, 9, 10, 99, 100, 1 << 32, u64::MAX][i % 7];
            let weight = u64::MAX - n_bytes;
            pairs.push((Key(*key), BlockBytesWeight { n_bytes, weight }));
            sizes.push(format!(
                r#"["{}",{{"n_bytes":{n_bytes},"weight":{weight}}}]"#,
                hex(key)
            ));
            let stamp = [
                "1999-12-31T23:59:59.999999999",
                "2000-02-29T00:00:00",
                "2001-03-01T12:13:14.050",
            ][i % 3];
            expired.push((Stamp(stamp.parse().unwrap()), Key(*key)));
            ages.push(format!(r#"["{stamp}","{}"]"#, hex(key)));
        }
        sizes_at(&mut out, now(), Sizes((SIZES, &pairs)));
        writeln!(expected, r#"["{TIME}",["{SIZES}",[{}]]]"#, sizes.join(",")).unwrap();
        expired_at(&mut out, now(), Expired((EXPIRE, expired)));
        writeln!(expected, r#"["{TIME}",["{EXPIRE}",[{}]]]"#, ages.join(",")).unwrap();
    }
    drop(out);
    check("boundaries.jsonl", expected, 4 * lengths.len());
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
    let a = Prune((
        label,
        vec![BlockHash(Wide([0; 32])), BlockHash(Wide([255; 32]))],
    ));
    let txs = vec![ConsensusTxHash(Wide([7; 32]))];
    let c = Commit((label, BLOCKS, vec![BlockHash(Wide([23; 32]))], TXS, &txs));
    let bytes = vec![
        (
            Key([1; 32]),
            BlockBytesWeight {
                n_bytes: 0,
                weight: u64::MAX,
            },
        ),
        (
            Key([2; 32]),
            BlockBytesWeight {
                n_bytes: 42,
                weight: 17,
            },
        ),
    ];
    let b = Sizes((label, &bytes));
    let e = Expired((
        label,
        vec![(Stamp(now()), Key([3; 32])), (Stamp(now()), Key([4; 32]))],
    ));
    let s = Sizes((label, &vec![]));
    let t = Expired((label, vec![]));
    let count = cuts(&a, &a.0)
        + cuts(&b, &b.0)
        + cuts(&c, &c.0)
        + cuts(&e, &e.0)
        + cuts(&s, &s.0)
        + cuts(&t, &t.0);
    println!("{count} compact output limits");
}
