//! Fixed-clock and rollover checks using synthetic local files and IPv4 values.
use base::records::{Liner, Writer};
use chrono::{NaiveDate, NaiveDateTime};
use node::diag::{
    address, address_at, address_text, buffer, decimal, query, query_at, retain_pairs, Event,
    NodeIp, Query, Round, Stamp, Wide,
};
use std::{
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

const REQUEST: [&str; 2] = ["Registering request", "Rpc requester request"];
const ADDRESS: [&str; 2] = [
    "closing gossip stream because peer is already connected",
    "marking node_ip as verified",
];
const TIME: &str = "2024-02-29T23:59:59.012345678";

fn at() -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2024, 2, 29)
        .unwrap()
        .and_hms_nano_opt(23, 59, 59, 12_345_678)
        .unwrap()
}

fn sink(name: &str) -> Liner {
    assert!(!std::path::Path::new(name).exists());
    Liner::new(name.into())
}

fn expected_query(dest: &mut Vec<u8>, stamp: &str, label: &str, n: u64, hash: &[u8; 32]) {
    write!(
        dest,
        "[\"{stamp}\",[\"{label}\",{{\"after_round\":{n},\"until_block_hash\":\"0x"
    )
    .unwrap();
    for byte in hash {
        write!(dest, "{byte:02x}").unwrap();
    }
    dest.extend_from_slice(b"\"}]]\n");
}

fn expected_ip(dest: &mut Vec<u8>, stamp: &str, label: &str, ip: &str) {
    writeln!(dest, "[\"{stamp}\",[\"{label}\",{{\"Ip\":\"{ip}\"}}]]").unwrap();
}

fn compare(path: &str, expected: Vec<u8>, rows: usize) {
    let actual = fs::read(path).unwrap();
    assert_eq!(actual.len(), expected.len());
    assert_eq!(actual.iter().zip(&expected).position(|(a, b)| a != b), None);
    assert_eq!(actual.iter().filter(|x| **x == 10).count(), rows);
    println!("{path} {rows} rows {} bytes", actual.len());
}

#[test]
fn distinct_ownership_and_clocked_entries() {
    type Pair<T> = (&'static str, T);
    assert_eq!(size_of::<NodeIp>(), 4);
    assert_eq!(size_of::<Event<&Query>>(), 24);
    assert_eq!(size_of::<Event<NodeIp>>(), 24);
    assert_eq!(offset_of!(Pair<&Query>, 1), 16);
    assert_eq!(offset_of!(Pair<NodeIp>, 1), 16);
    assert_eq!(size_of::<(Stamp, Event<&Query>)>(), 40);
    assert_eq!(size_of::<(Stamp, Event<NodeIp>)>(), 40);
    let mut w = Writer {
        prefix: "dated".to_owned(),
        rest: [0; 6],
        liner: Some(sink("old")),
        date: NaiveDate::MIN,
        last: at(),
        hour: None,
        flushed: false,
    };
    let data = Query {
        after_round: Round(u64::MAX),
        until_block_hash: Wide([0; 32]),
    };
    let a = query(&mut w, Event((REQUEST[0], &data)));
    assert_eq!(w.last, a);
    let b = address(
        &mut w,
        Event((ADDRESS[1], NodeIp(Ipv4Addr::new(192, 0, 2, 1)))),
    );
    assert_eq!(w.last, b);
    drop(w);
    let mut out = buffer(280);
    expected_query(&mut out, &format!("{a:?}"), REQUEST[0], u64::MAX, &[0; 32]);
    if a.date() != b.date() {
        assert_eq!(fs::read(format!("dated/{:?}", a.date())).unwrap(), out);
        out.clear();
    }
    expected_ip(&mut out, &format!("{b:?}"), ADDRESS[1], "192.0.2.1");
    assert_eq!(fs::read(format!("dated/{:?}", b.date())).unwrap(), out);
    retain_pairs();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}

#[test]
fn query_is_borrowed_and_wide() {
    let mut words = vec![u64::MAX];
    for i in 0..20 {
        let n = 10u64.pow(i);
        words.extend([n - 1, n, n + 1]);
    }
    assert_eq!(words.len(), 61);
    let mut out = buffer(1 << 22);
    let mut file = sink("queries.jsonl");
    let mut tmp = itoa::Buffer::new();
    for n in words {
        assert_eq!(decimal(n, &mut tmp), n.to_string());
        for start in 0..=u8::MAX {
            let hash = std::array::from_fn(|i| start.wrapping_add(i as u8));
            let payload = Query {
                after_round: Round(n),
                until_block_hash: Wide(hash),
            };
            for label in REQUEST {
                query_at(&mut file, at(), Event((label, &payload)));
                expected_query(&mut out, TIME, label, n, &hash);
            }
            assert_eq!(payload.after_round.0, n);
            assert_eq!(payload.until_block_hash.0, hash);
        }
    }
    drop(file);
    compare("queries.jsonl", out, 31232);
}

#[test]
fn each_octet_at_each_position() {
    let mut out = buffer(1 << 17);
    let mut file = sink("addresses.jsonl");
    for pos in 0..4 {
        for n in 0..=u8::MAX {
            let mut octets = [0, 9, 100, 255];
            octets[pos] = n;
            let [a, b, c, d] = octets;
            let text = format!("{a}.{b}.{c}.{d}");
            let ip = Ipv4Addr::from(octets);
            assert_eq!(address_text(ip), format!("\"{text}\"").as_bytes());
            for label in ADDRESS {
                address_at(&mut file, at(), Event((label, NodeIp(ip))));
                expected_ip(&mut out, TIME, label, &text);
            }
        }
    }
    drop(file);
    compare("addresses.jsonl", out, 2048);
}

struct Limited(Vec<u8>, usize);
impl Write for Limited {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = bytes.len().min(self.1 - self.0.len());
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
fn limits<T: Serialize>(event: Event<T>) -> usize
where
    Event<T>: Serialize,
{
    let reference = serde_json::to_vec(&event.0).unwrap();
    assert_eq!(
        serde_json::to_string_pretty(&event.0).unwrap(),
        serde_json::to_string_pretty(&event).unwrap()
    );
    for n in 0..=reference.len() {
        let mut sink = Limited(Vec::new(), n);
        let result = serde_json::to_writer(&mut sink, &event);
        assert_eq!(sink.0, reference[..n]);
        if n == reference.len() {
            result.unwrap();
        } else {
            assert!(result.unwrap_err().is_io());
        }
    }
    reference.len() + 1
}

use serde::Serialize;
#[test]
fn interrupted_label_and_payload_writes() {
    let label = "quote\"\\\n\t\u{1}λ";
    let data = Query {
        after_round: Round(0),
        until_block_hash: Wide([0xff; 32]),
    };
    let q = limits(Event((label, &data)));
    let ip = limits(Event((label, NodeIp(Ipv4Addr::new(255, 255, 255, 255)))));
    println!("{} output limits", q + ip);
}
