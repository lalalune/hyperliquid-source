//! Mempool snapshots and iterator layout checks for Linux node #115.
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

use std::collections::{BTreeMap, VecDeque};
const LABEL: &str = "Size stats";
const NAMES: [&str; 6] = [
    "committed_tx_hashes",
    "proposable_txs",
    "unproposable_txs",
    "blocks",
    "certified_hashes",
    "rpc_requests",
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
fn layout() {
    retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
    type Row = (&'static str, Counts, Vec<TimeEntry<'static>>);
    assert_eq!(size_of::<Arrival>(), 88);
    assert_eq!(offset_of!(Arrival, time), 0);
    assert_eq!(size_of::<(Key, Arrival)>(), 120);
    assert_eq!(offset_of!((Key, Arrival), 1), 32);
    assert_eq!(size_of::<TimeEntry<'_>>(), 16);
    assert_eq!(size_of::<Records<'_>>(), 72);
    assert_eq!(size_of::<Count>(), 24);
    assert_eq!(size_of::<Row>(), 184);
    assert_eq!(
        [offset_of!(Row, 0), offset_of!(Row, 1), offset_of!(Row, 2)],
        [0, 16, 160]
    );
    assert_eq!(offset_of!((Stamp, &Row), 1), 16);
}

fn packed(day: i32, s: u32, n: u32) -> NaiveDateTime {
    let d = chrono::NaiveDate::from_yo_opt(day >> 13, ((day >> 4) & 511) as u32).unwrap();
    let t = chrono::NaiveTime::from_num_seconds_from_midnight_opt(s, n).unwrap();
    d.and_time(t)
}
fn value(t: NaiveDateTime) -> Arrival {
    Arrival {
        time: Stamp(t),
        padding: 0,
        rest: [0; 9],
    }
}
fn counts(numbers: [u64; 6]) -> Counts {
    std::array::from_fn(|i| (NAMES[i], numbers[i]))
}
fn output(w: &mut Liner, nums: [u64; 6], rows: Vec<TimeEntry<'_>>, expected: &mut String) {
    assert_eq!(nums[1], rows.len() as u64);
    let pairs = counts(nums);
    let keys = rows
        .iter()
        .map(|(k, t)| format!(r#"["{}","{:?}"]"#, hex(&k.0), t.0))
        .collect::<Vec<_>>();
    let stat = pairs
        .iter()
        .map(|(s, n)| format!(r#"["{s}",{n}]"#))
        .collect::<Vec<_>>();
    report_at(w, now(), &Statistics((LABEL, pairs, rows)));
    writeln!(
        expected,
        r#"["{TIME}",["{LABEL}",[{}],[{}]]]"#,
        stat.join(","),
        keys.join(",")
    )
    .unwrap();
}

#[test]
fn recorded() {
    let input = fs::read_to_string("observed.tsv").unwrap();
    let mut w = sink("recorded.jsonl");
    let mut expected = String::new();
    for line in input.lines() {
        let mut cells = line.split('\t');
        let id = cells.next().unwrap();
        let nums = std::array::from_fn(|_| cells.next().unwrap().parse::<u64>().unwrap());
        let keys = cells.next().unwrap();
        assert!(cells.next().is_none());
        let mut book = BTreeMap::new();
        let mut native = Vec::new();
        if keys != "-" {
            for item in keys.split(',') {
                let mut p = item.split('/');
                let hash = decode(p.next().unwrap());
                let t = packed(
                    p.next().unwrap().parse().unwrap(),
                    p.next().unwrap().parse().unwrap(),
                    p.next().unwrap().parse().unwrap(),
                );
                assert!(p.next().is_none());
                native.push((hash, t));
                assert!(book.insert(Key(hash), value(t)).is_none());
            }
        }
        let mut arrivals = gather(Records::Tree(book.iter()));
        order(&mut arrivals);
        assert_eq!(
            arrivals.iter().map(|(k, t)| (k.0, t.0)).collect::<Vec<_>>(),
            native,
            "{id}"
        );
        output(&mut w, nums, arrivals, &mut expected);
    }
    drop(w);
    check("recorded.jsonl", expected, 321);
}

fn item(i: usize) -> (Key, Arrival) {
    let mut k = [0u8; 32];
    k[..8].copy_from_slice(&(i as u64).to_be_bytes());
    k[31] = (i as u8).wrapping_mul(19);
    (
        Key(k),
        value(packed(0xfd55ea, 70 + (i % 4) as u32, ((i / 4) % 3) as u32)),
    )
}
#[test]
fn both_layouts() {
    let lengths = [
        0usize, 1, 2, 3, 7, 11, 12, 19, 20, 21, 22, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1024,
    ];
    let mut w = sink("boundaries.jsonl");
    let mut expected = String::new();
    for n in lengths {
        let tree: BTreeMap<_, _> = (0..n).rev().map(item).collect();
        let mut values: Vec<_> = (0..n).map(item).collect();
        values.rotate_right(n / 2);
        let mut ring = VecDeque::from(values);
        ring.rotate_left(n / 2);
        if n > 1 {
            assert!(!ring.as_slices().1.is_empty());
        }
        let mut a = gather(Records::Tree(tree.iter()));
        let mut b = gather(Records::Ring(ring.iter()));
        assert_eq!((a.len(), b.len()), (n, n));
        for ((key, t), (k, v)) in a.iter().zip(tree.iter()) {
            assert!(std::ptr::eq(*key, k) && std::ptr::eq(*t, &v.time));
        }
        for ((key, t), (k, v)) in b.iter().zip(ring.iter()) {
            assert!(std::ptr::eq(*key, k) && std::ptr::eq(*t, &v.time));
        }
        order(&mut a);
        order(&mut b);
        let want = (0..4).flat_map(|s| {
            (0..3).flat_map(move |ns| (0..n).filter(move |i| i % 4 == s && (i / 4) % 3 == ns))
        });
        let wanted = want.map(|i| item(i).0 .0).collect::<Vec<_>>();
        for rows in [a, b] {
            assert_eq!(rows.iter().map(|(k, _)| k.0).collect::<Vec<_>>(), wanted);
            output(
                &mut w,
                [0, n as u64, u64::MAX, 1 << 32, 10, 37],
                rows,
                &mut expected,
            );
        }
    }
    drop(w);
    check("boundaries.jsonl", expected, 2 * lengths.len());
}

#[test]
fn equal_instants_keep_input_order() {
    let time = packed(0xfd55ea, 86399, 1_000_000_001);
    let rows: VecDeque<_> = (0u8..42)
        .rev()
        .map(|b| (Key([b; 32]), value(time)))
        .collect();
    let mut items = gather(Records::Ring(rows.iter()));
    order(&mut items);
    assert!(items.iter().map(|(k, _)| k.0[0]).eq((0..42).rev()));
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
    let key = Key([0xaa; 32]);
    let other = Key([0; 32]);
    let t = Stamp(now());
    let mut total = 0;
    for pairs in [vec![], vec![(&key, &t)], vec![(&key, &t), (&other, &t)]] {
        let mut names = counts([u64::MAX, pairs.len() as u64, 0, 1 << 32, 20, 1]);
        names[2].0 = "λ\"test\\\0";
        let row = Statistics(("prefix\t\n", names, pairs));
        total += cuts(&row, &row.0);
    }
    println!("{total} compact output limits");
}
