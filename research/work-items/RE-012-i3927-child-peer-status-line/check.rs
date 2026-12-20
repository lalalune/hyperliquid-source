//! Exercise the comparison and both line entry points on synthetic snapshots.
use base::records::{Liner, Writer};
use chrono::{NaiveDate, NaiveDateTime};
use node::diag::*;
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    hint::black_box,
    io::{self, Write},
    mem::{offset_of, size_of},
    net::Ipv4Addr,
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn opaque(_: *const u8) {
    panic!("unexpected sampler path")
}

const LABEL: &str = "child_peers status";
type Pair = (NodeIp, PeerConnectionStatus);

fn pair(ip: Ipv4Addr, verified: bool, count: u64) -> Pair {
    (
        NodeIp(ip),
        PeerConnectionStatus {
            verified,
            connection_count: count,
        },
    )
}
fn sink(path: &str) -> Liner {
    assert!(!std::path::Path::new(path).exists());
    Liner::new(path.to_string())
}

fn load(kind: &str, rows: &[Pair]) -> Members {
    assert!(rows.windows(2).all(|w| w[0].0 < w[1].0));
    match kind {
        "tree" => Members::Tree(rows.iter().rev().copied().collect::<BTreeMap<_, _>>()),
        "ring" => Members::Ring(VecDeque::from(rows.to_vec())),
        "wrapped" => {
            let n = rows.len();
            let mut q = VecDeque::from(rows.to_vec());
            q.rotate_left(n / 2);
            for (dst, src) in q.iter_mut().zip(rows) {
                *dst = *src;
            }
            let (a, b) = q.as_slices();
            assert_eq!(a.len() + b.len(), n);
            if n >= 2 {
                assert!(!a.is_empty() && !b.is_empty());
            }
            Members::Ring(q)
        }
        _ => panic!("unknown storage"),
    }
}

fn from_hex(s: &str) -> Vec<u8> {
    assert!(s.is_ascii() && s.len() % 2 == 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn entry(s: &str) -> Pair {
    let mut fields = s.split(',');
    let ip = fields.next().unwrap().parse().unwrap();
    let flag = match fields.next().unwrap() {
        "0" => false,
        "1" => true,
        _ => panic!("not a flag"),
    };
    let count = fields.next().unwrap().parse().unwrap();
    assert!(fields.next().is_none());
    pair(ip, flag, count)
}

#[test]
fn recorded_snapshot_history() {
    let mut file = sink("history.jsonl");
    let mut cache: Option<(&str, Members)> = None;
    let (mut cases, mut entries, mut emitted) = (0, 0, 0);
    let mut expected = buffer(1 << 20);
    let lines = fs::read_to_string("cases.tsv").unwrap();
    for row in lines.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        assert_eq!(fields.len(), 6);
        let mut input = fields[0].split_ascii_whitespace();
        let ts = input.next().unwrap().parse::<NaiveDateTime>().unwrap();
        let pairs: Vec<_> = input.map(entry).collect();
        let fresh = load(fields[2], &pairs);
        assert_eq!(cache.as_ref().map_or("-", |(k, _)| *k), fields[1]);
        assert_eq!(fresh.length(), pairs.len());
        let changed = cache.as_ref().is_none_or(|(_, old)| !same(old, &fresh));
        assert_eq!(changed, fields[3] == "1", "case {cases}");
        let line = from_hex(fields[5]);
        assert_eq!(changed, !line.is_empty());
        if changed {
            let item = Report((LABEL, &fresh));
            let mut current = serde_json::to_vec(&(Stamp(ts), item)).unwrap();
            current.push(b'\n');
            assert_eq!(current, line, "case {cases}");
            publish_at(&mut file, ts, Report((LABEL, &fresh)));
            expected.extend_from_slice(&line);
            cache = Some((fields[2], fresh));
            emitted += 1;
        }
        entries += pairs.len();
        cases += 1;
    }
    drop(file);
    assert_eq!(
        (cases, entries, emitted, expected.len()),
        (324, 12536, 289, 815216)
    );
    let actual = fs::read("history.jsonl").unwrap();
    assert_eq!(actual.len(), expected.len());
    assert_eq!(actual.iter().zip(&expected).position(|(a, b)| a != b), None);
    println!(
        "history {cases} snapshots {entries} entries {emitted} reports {} bytes",
        actual.len()
    );
}

fn values() -> Vec<u64> {
    let mut v = Vec::new();
    grow(&mut v, 61);
    for n in 0..20 {
        let d = 10u64.pow(n);
        v[n as usize * 3..n as usize * 3 + 3].copy_from_slice(&[d - 1, d, d + 1]);
    }
    v[60] = u64::MAX;
    v
}

fn fields(pair: Pair) -> String {
    let (ip, s) = pair;
    let [a, b, c, d] = ip.0.octets();
    format!(
        "[{{\"Ip\":\"{a}.{b}.{c}.{d}\"}},{{\"verified\":{},\"connection_count\":{}}}]",
        s.verified, s.connection_count
    )
}

#[test]
fn typed_layout_and_storage() {
    assert_eq!(size_of::<NodeIp>(), 4);
    assert_eq!(
        (
            size_of::<PeerConnectionStatus>(),
            offset_of!(PeerConnectionStatus, verified),
            offset_of!(PeerConnectionStatus, connection_count)
        ),
        (16, 8, 0)
    );
    assert_eq!((size_of::<Pair>(), offset_of!(Pair, 1)), (24, 8));
    assert_eq!(size_of::<Iter<'_, NodeIp, PeerConnectionStatus>>(), 72);
    assert_eq!(size_of::<Report<'_>>(), 24);
    let numbers = values();
    let mut defaults = Vec::new();
    resize(&mut defaults, numbers.len());
    let mut decimal = itoa::Buffer::new();
    let mut out = buffer(1 << 17);
    let mut rows = 0;
    for pos in 0..4 {
        for octet in 0..=u8::MAX {
            let mut bytes = [0, 9, 100, 255];
            bytes[pos] = octet;
            let ip = Ipv4Addr::from(bytes);
            let n = numbers[(pos * 256 + octet as usize) % numbers.len()];
            assert_eq!(digits(n, &mut decimal), n.to_string());
            assert_eq!(address_text(ip), format!("\"{ip}\"").as_bytes());
            for flag in [false, true] {
                let value = pair(ip, flag, n);
                let a = load("ring", &[value]);
                let b = load("tree", &[value]);
                assert!(same(&a, &b) && same(&b, &a));
                assert!(!same(&a, &load("tree", &[pair(ip, !flag, n)])));
                assert!(!same(&b, &load("ring", &[pair(ip, flag, n ^ (1 << 63))])));
                let mut other = bytes;
                other[pos] ^= 1;
                assert!(!same(&a, &load("tree", &[pair(other.into(), flag, n)])));
                let text = format!("[{}]", fields(value));
                assert_eq!(serde_json::to_vec(&a).unwrap(), text.as_bytes());
                assert_eq!(serde_json::to_vec(&b).unwrap(), text.as_bytes());
                let mut s = serde_json::Serializer::new(Vec::new());
                value.1.serialize(&mut s).unwrap();
                assert_eq!(
                    s.into_inner(),
                    format!("{{\"verified\":{flag},\"connection_count\":{n}}}").as_bytes()
                );
                writeln!(out, "{text}").unwrap();
                rows += 1;
            }
        }
    }
    assert_eq!(rows, 2048);
    assert!(defaults
        .iter()
        .all(|v| !v.verified && v.connection_count == 0));
    fs::write("boundary.jsonl", &out).unwrap();
    println!("boundary {rows} arrays {} bytes", out.len());
}

#[test]
fn clocked_and_disabled() {
    let start = NaiveDate::from_ymd_opt(2024, 2, 29)
        .unwrap()
        .and_hms_opt(12, 0, 0)
        .unwrap();
    let mut writer = Writer {
        prefix: "dated".into(),
        rest: [0; 6],
        liner: None,
        date: NaiveDate::MIN,
        last: start,
        hour: None,
        flushed: false,
    };
    let ip = Ipv4Addr::new(192, 0, 2, 1);
    let items = [pair(ip, true, u64::MAX)];
    let map = load("tree", &items);
    write_ip(&mut writer, items[0].0);
    publish(&mut writer, Report((LABEL, &map)));
    assert_eq!(writer.last, start);
    assert!(!std::path::Path::new("dated").exists());
    writer.liner = Some(sink("old"));
    let stamp = publish(&mut writer, Report((LABEL, &map)));
    assert_eq!(writer.last, stamp);
    drop(writer);
    let expected = format!("[\"{stamp:?}\",[\"{LABEL}\",[{}]]]\n", fields(items[0]));
    assert_eq!(
        fs::read(format!("dated/{:?}", stamp.date())).unwrap(),
        expected.as_bytes()
    );
    assert_eq!(map.length(), 1);
    retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}

struct Limit(Vec<u8>, usize);
impl Write for Limit {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = bytes.len().min(self.1 - self.0.len());
        if !bytes.is_empty() && n == 0 {
            return Err(io::Error::other("full"));
        }
        self.0.extend_from_slice(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn every_output_limit() {
    let a = pair(Ipv4Addr::new(0, 9, 10, 255), false, 0);
    let b = pair(Ipv4Addr::new(192, 0, 2, 9), true, u64::MAX);
    let mut attempts = 0;
    for kind in ["ring", "wrapped", "tree"] {
        let map = load(kind, &[a, b]);
        let item = Report(("quote\"\\\n\tλ", &map));
        let reference = serde_json::to_vec(&item.0).unwrap();
        assert_eq!(
            serde_json::to_vec_pretty(&item.0).unwrap(),
            serde_json::to_vec_pretty(&item).unwrap()
        );
        for n in 0..=reference.len() {
            let mut w = Limit(Vec::new(), n);
            let result = serde_json::to_writer(&mut w, &item);
            assert_eq!(w.0, reference[..n]);
            if n == reference.len() {
                result.unwrap();
            } else {
                assert!(result.unwrap_err().is_io());
            }
            attempts += 1;
        }
        assert_eq!(serde_json::to_vec(&item).unwrap(), reference);
        assert!(same(&map, &load("tree", &[a, b])));
        assert!(!same(&map, &load("ring", &[a])));
    }
    println!("{attempts} output limits");
}

#[cfg(all(debug_assertions, not(ordinary)))]
#[test]
#[should_panic(expected = "last.is_none_or")]
fn invalid_sequence_is_detected() {
    let item = pair(Ipv4Addr::LOCALHOST, true, 1);
    let map = Members::Ring(VecDeque::from([item, item]));
    let _ = serde_json::to_vec(&map);
}
