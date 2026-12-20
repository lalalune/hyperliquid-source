//! Synthetic records and local output only. No exchange or network service.
use base::records::{Liner, Writer};
use chrono::{NaiveDate, NaiveDateTime};
use node::diag::{
    buffer, decimal, request, request_at, retain, timeout, timeout_at, Body, Key, Peer, Query,
    Round, Wide,
};
use std::{
    fs,
    hint::black_box,
    io::{self, Write},
    mem::{offset_of, size_of},
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn opaque(_: *const u8) {
    panic!("unexpected latency sampler")
}

const REQUEST: &str = "Received rpc request";
const TIMEOUT: &str = "Peer timed out";
const FIXED: &str = "2024-02-29T07:08:09.010203";

fn now() -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2024, 2, 29)
        .unwrap()
        .and_hms_nano_opt(7, 8, 9, 10_203_000)
        .unwrap()
}

fn sink(name: &str) -> Liner {
    assert!(!std::path::Path::new(name).exists());
    Liner::new(name.into())
}

fn query(value: u64, hash: [u8; 32]) -> Query {
    Query {
        after_round: Round(value),
        until_block_hash: Wide(hash),
    }
}

fn expected(out: &mut Vec<u8>, stamp: &str, label: &str, key: &[u8], word: u64, hash: &[u8; 32]) {
    write!(out, "[\"{stamp}\",[\"{label}\",\"0x").unwrap();
    for byte in key {
        write!(out, "{byte:02x}").unwrap();
    }
    write!(out, "\",{{\"after_round\":{word},\"until_block_hash\":\"0x").unwrap();
    for byte in hash {
        write!(out, "{byte:02x}").unwrap();
    }
    out.extend_from_slice(b"\"}]]\n");
}

#[test]
fn typed_layout_and_clocked_writes() {
    assert_eq!(size_of::<Body<Key>>(), 88);
    assert_eq!(size_of::<Body<Peer>>(), 80);
    assert_eq!(size_of::<Query>(), 40);
    assert_eq!(offset_of!(Query, after_round), 32);
    assert_eq!(offset_of!(Query, until_block_hash), 0);
    type Fields<T> = (&'static str, T, Query);
    assert_eq!(offset_of!(Fields<Key>, 1), 16);
    assert_eq!(offset_of!(Fields<Peer>, 1), 16);
    assert_eq!(offset_of!(Fields<Key>, 2), 48);
    assert_eq!(offset_of!(Fields<Peer>, 2), 40);
    let mut writer = Writer {
        prefix: "daily".to_owned(),
        rest: [0; 6],
        liner: Some(sink("yesterday")),
        date: NaiveDate::MIN,
        last: now(),
        hour: None,
        flushed: false,
    };
    let a = request(
        &mut writer,
        Body((REQUEST, Key([0xa0; 32]), query(0, [0; 32]))),
    );
    assert_eq!(writer.last, a);
    let b = timeout(
        &mut writer,
        Body((TIMEOUT, Peer([0; 20]), query(u64::MAX, [0xff; 32]))),
    );
    assert_eq!(writer.last, b);
    drop(writer);
    let mut data = buffer(512);
    expected(
        &mut data,
        &format!("{a:?}"),
        REQUEST,
        &[0xa0; 32],
        0,
        &[0; 32],
    );
    if a.date() != b.date() {
        assert_eq!(fs::read(format!("daily/{:?}", a.date())).unwrap(), data);
        data.clear();
    }
    expected(
        &mut data,
        &format!("{b:?}"),
        TIMEOUT,
        &[0; 20],
        u64::MAX,
        &[0xff; 32],
    );
    assert_eq!(fs::read(format!("daily/{:?}", b.date())).unwrap(), data);
    retain();
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}

#[test]
fn every_byte_position_and_decimal_transition() {
    let mut words = vec![u64::MAX];
    for k in 0..20 {
        let x = 10u64.pow(k);
        words.extend([x - 1, x, x + 1]);
    }
    words.sort_unstable();
    words.dedup();
    assert_eq!(words.len(), 61);
    let mut line = sink("observed.jsonl");
    let mut expected_stream = buffer(1 << 22);
    let mut tmp = itoa::Buffer::new();
    for n in words {
        assert_eq!(decimal(n, &mut tmp), n.to_string());
        for start in 0..=u8::MAX {
            let key = std::array::from_fn(|i| start.wrapping_add(i as u8));
            let peer = std::array::from_fn(|i| start.wrapping_sub(i as u8));
            let hash = std::array::from_fn(|i| start.wrapping_add((i * 7) as u8) ^ 0xa5);
            request_at(&mut line, now(), Body((REQUEST, Key(key), query(n, hash))));
            expected(&mut expected_stream, FIXED, REQUEST, &key, n, &hash);
            timeout_at(
                &mut line,
                now(),
                Body((TIMEOUT, Peer(peer), query(n, hash))),
            );
            expected(&mut expected_stream, FIXED, TIMEOUT, &peer, n, &hash);
        }
    }
    drop(line);
    let actual = fs::read("observed.jsonl").unwrap();
    assert_eq!(actual.len(), expected_stream.len());
    assert_eq!(
        actual
            .iter()
            .zip(&expected_stream)
            .position(|(a, b)| a != b),
        None
    );
    let rows = actual.iter().filter(|x| **x == 10).count();
    assert_eq!(rows, 31232);
    println!("{rows} fixed-clock records, {} bytes", actual.len());
}

struct Limit {
    left: usize,
    data: Vec<u8>,
}
impl Write for Limit {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if !b.is_empty() && self.left == 0 {
            return Err(io::Error::other("end of test buffer"));
        }
        let n = b.len().min(self.left);
        self.data.extend_from_slice(&b[..n]);
        self.left -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check_cuts<K: serde::Serialize>(body: Body<K>) -> usize {
    let reference = serde_json::to_vec(&body.0).unwrap();
    assert_eq!(serde_json::to_vec(&body).unwrap(), reference);
    assert_eq!(
        serde_json::to_string_pretty(&body).unwrap(),
        serde_json::to_string_pretty(&body.0).unwrap()
    );
    for n in 0..=reference.len() {
        let mut out = Limit {
            left: n,
            data: Vec::new(),
        };
        let result = serde_json::to_writer(&mut out, &body);
        assert_eq!(out.data, reference[..n]);
        if n == reference.len() {
            result.unwrap();
        } else {
            assert!(result.unwrap_err().is_io());
        }
    }
    reference.len() + 1
}

#[test]
fn escaped_labels_and_partial_writes() {
    let label = "x\"\\\n\t\u{1}λ";
    let a = check_cuts(Body((label, Key([0; 32]), query(u64::MAX, [3; 32]))));
    let b = check_cuts(Body((label, Peer([1; 20]), query(0, [0; 32]))));
    println!("{} exact and short write limits", a + b);
}
