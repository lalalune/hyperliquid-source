//! Synthetic records, an independent byte oracle and local temporary outputs.
use base::records::{Liner, Writer};
use chrono::{NaiveDate, NaiveDateTime};
use node::diag::{buffer, latency, latency_at, retain, Ema, Iter, L1Map, H160};
use std::{
    collections::{BTreeMap, VecDeque},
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

type Data = L1Map<H160, Ema>;
const WHEN: &str = "2024-02-29T23:59:59.012345678";
const NUMBERS: &[(f64, &str)] = &[
    (0.0, "0.0"),
    (-0.0, "-0.0"),
    (1.5, "1.5"),
    (-2.25, "-2.25"),
    (f64::INFINITY, "null"),
    (f64::NEG_INFINITY, "null"),
    (f64::NAN, "null"),
    (f64::from_bits(0xfff0_0000_0000_0001), "null"),
    (f64::from_bits(1), "5e-324"),
    (f64::MIN_POSITIVE, "2.2250738585072014e-308"),
    (f64::MAX, "1.7976931348623157e+308"),
    (9007199254740992.0, "9007199254740992.0"),
    (0.125, "0.125"),
];

fn fixed() -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2024, 2, 29)
        .unwrap()
        .and_hms_nano_opt(23, 59, 59, 12_345_678)
        .unwrap()
}

fn key(i: usize) -> [u8; 20] {
    let mut bytes = [0u8; 20];
    bytes[..4].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
    for (j, b) in bytes[4..].iter_mut().enumerate() {
        *b = (i as u8).wrapping_add(j as u8);
    }
    bytes
}

fn pair(i: usize) -> (H160, Ema) {
    (H160(key(i)), Ema(NUMBERS[i % NUMBERS.len()].0))
}

// Fill the allocation before rotation. The chosen split is checked before
// serialization, including exact fill and the two empty spans.
fn ring(cap: usize, head: usize, count: usize) -> Data {
    assert!(count <= cap && (head < cap || (cap == 0 && head == 0)));
    let mut deque = VecDeque::with_capacity(cap);
    assert_eq!(deque.capacity(), cap);
    for i in 0..cap {
        deque.push_back(pair((cap + i - head) % cap));
    }
    deque.rotate_left(head);
    deque.truncate(count);
    let (a, b) = deque.as_slices();
    let left = count.min(cap - head);
    assert_eq!((a.len(), b.len()), (left, count - left));
    L1Map::Ring(deque)
}

fn tree(count: usize) -> Data {
    let mut tree = BTreeMap::new();
    for i in (0..count).rev() {
        let (k, v) = pair(i);
        assert!(tree.insert(k, v).is_none());
    }
    L1Map::Tree(tree)
}

fn expected(out: &mut Vec<u8>, stamp: &str, n: usize) {
    write!(out, "[\"{stamp}\",[").unwrap();
    for i in 0..n {
        if i != 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"[\"0x");
        for b in key(i) {
            write!(out, "{b:02x}").unwrap();
        }
        write!(out, "\",{}]", NUMBERS[i % NUMBERS.len()].1).unwrap();
    }
    out.extend_from_slice(b"]]\n");
}

fn check_items(data: &Data, count: usize) {
    let mut seq = data.iter();
    for i in 0..count {
        assert_eq!(seq.size_hint(), (count - i, Some(count - i)));
        let (k, v) = seq.next().unwrap();
        assert_eq!(k.0, key(i));
        assert_eq!(v.0.to_bits(), pair(i).1 .0.to_bits());
    }
    assert_eq!(seq.size_hint(), (0, Some(0)));
    assert!(seq.next().is_none() && seq.next().is_none());
}

fn sink(name: &str) -> Liner {
    assert!(!std::path::Path::new(name).exists());
    Liner::new(name.to_owned())
}

fn check_file(name: &str, out: Vec<u8>, count: usize) {
    let actual = fs::read(name).unwrap();
    assert_eq!(actual.len(), out.len());
    assert_eq!(actual.iter().zip(&out).position(|(a, b)| a != b), None);
    assert_eq!(actual.iter().filter(|&&b| b == 10).count(), count);
    println!("{name} {count} rows {} bytes", actual.len());
}

#[test]
fn all_ring_heads_and_lengths() {
    let mut file = sink("rings.jsonl");
    let mut out = buffer(1 << 20);
    let mut rows = 0;
    for cap in 0..=17usize {
        for head in 0..cap.max(1) {
            for n in 0..=cap {
                let data = ring(cap, head, n);
                check_items(&data, n);
                latency_at(&mut file, fixed(), data);
                expected(&mut out, WHEN, n);
                rows += 1;
            }
        }
    }
    drop(file);
    assert_eq!(rows, 1939);
    check_file("rings.jsonl", out, rows);
}

#[test]
fn empty_single_and_multi_level_trees() {
    let mut file = sink("trees.jsonl");
    let mut out = buffer(1 << 19);
    let sizes = [
        0, 1, 2, 5, 6, 10, 11, 12, 13, 17, 23, 24, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1024,
        4097,
    ];
    for n in sizes {
        let data = tree(n);
        check_items(&data, n);
        let ring = ring(n, n / 2, n);
        assert_eq!(
            serde_json::to_vec(&data).unwrap(),
            serde_json::to_vec(&ring).unwrap()
        );
        latency_at(&mut file, fixed(), data);
        expected(&mut out, WHEN, n);
    }
    drop(file);
    check_file("trees.jsonl", out, sizes.len());
}

#[test]
fn owned_maps_and_clocked_entry() {
    assert_eq!(size_of::<Data>(), 32);
    assert_eq!(size_of::<Iter<'_, H160, Ema>>(), 72);
    assert_eq!(size_of::<(H160, Ema)>(), 32);
    assert_eq!(offset_of!((H160, Ema), 1), 24);
    assert_eq!(size_of::<(NaiveDateTime, Data)>(), 48);
    assert_eq!(offset_of!((NaiveDateTime, Data), 1), 16);
    let mut w = Writer {
        prefix: "dated".into(),
        rest: [0; 6],
        liner: None,
        date: NaiveDate::MIN,
        last: fixed(),
        hour: None,
        flushed: false,
    };
    latency(&mut w, tree(12));
    assert_eq!(w.last, fixed());
    assert!(!std::path::Path::new("dated").exists());
    w.liner = Some(sink("old"));
    let a = latency(&mut w, ring(13, 9, 12)).naive_utc();
    assert_eq!(w.last, a);
    let b = latency(&mut w, tree(129)).naive_utc();
    assert_eq!(w.last, b);
    drop(w);
    let mut out = buffer(9200);
    expected(&mut out, &format!("{a:?}"), 12);
    if a.date() != b.date() {
        assert_eq!(fs::read(format!("dated/{:?}", a.date())).unwrap(), out);
        out.clear();
    }
    expected(&mut out, &format!("{b:?}"), 129);
    assert_eq!(fs::read(format!("dated/{:?}", b.date())).unwrap(), out);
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
fn every_output_limit_and_retry() {
    let n = NUMBERS.len();
    let mut expected_line = Vec::new();
    expected(&mut expected_line, WHEN, n);
    let end = expected_line.len() - 1;
    let mut tries = 0;
    for map in [ring(n, n - 1, n), tree(n)] {
        let row = (fixed(), map);
        for limit in 0..=end {
            let mut w = Limit(Vec::new(), limit);
            let result = serde_json::to_writer(&mut w, &row);
            assert_eq!(w.0, expected_line[..limit]);
            if limit == end {
                result.unwrap();
            } else {
                assert!(result.unwrap_err().is_io());
            }
            tries += 1;
        }
        check_items(&row.1, n);
        assert_eq!(serde_json::to_vec(&row).unwrap(), expected_line[..end]);
    }
    println!("{tries} output limits");
}

#[test]
fn values_at_every_binary_exponent() {
    let mut values = vec![0.0];
    node::diag::resize_samples(&mut values, 8192);
    let mut raw = 0;
    let mut nulls = 0;
    for exp in 0..2048u64 {
        for sign in [0, 1u64 << 63] {
            for frac in [0, (1u64 << 52) - 1] {
                let bits = sign | (exp << 52) | frac;
                let f = f64::from_bits(bits);
                values[raw] = f;
                let encoded = serde_json::to_vec(&Ema(f)).unwrap();
                assert_eq!(encoded, serde_json::to_vec(&f).unwrap());
                assert_eq!(encoded == b"null", exp == 2047);
                nulls += usize::from(!f.is_finite());
                raw += 1;
            }
        }
    }
    assert_eq!((raw, nulls), (8192, 4));
    let mut map = VecDeque::new();
    for (i, f) in values.into_iter().enumerate() {
        map.push_back((H160(key(i)), Ema(f)));
    }
    let mut file = sink("exponents.jsonl");
    latency_at(&mut file, fixed(), L1Map::Ring(map));
    drop(file);
    let bytes = fs::read("exponents.jsonl").unwrap();
    assert_eq!(bytes.windows(4).filter(|s| *s == b"null").count(), 4);
    assert_eq!(bytes.windows(4).filter(|s| *s == b"[\"0x").count(), 8192);
    assert!(bytes.ends_with(b"]]]\n"));
    println!("exponents.jsonl {raw} pairs {} bytes", bytes.len());
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "last.is_none_or")]
fn repeated_peer_is_rejected_by_the_order_checker() {
    let input = Data::Ring(VecDeque::from([pair(1), pair(1)]));
    let _ = serde_json::to_vec(&input);
}
