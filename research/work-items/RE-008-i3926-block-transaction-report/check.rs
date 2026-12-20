//! Nested clocked reports and memory layout checks for Linux node #115.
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

const LABEL: &str = "handle_blocks_and_txs";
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
    assert_eq!(size_of::<Key>(), 32);
    assert_eq!(size_of::<Incoming>(), 432);
    assert_eq!(offset_of!(Incoming, items), 0);
    assert_eq!(offset_of!(Incoming, opaque), 24);
    assert_eq!(offset_of!(Incoming, id), 400);
    assert_eq!(size_of::<Item>(), 40);
    assert_eq!(offset_of!(Item, key), 0);
    assert_eq!(offset_of!(Item, suffix), 32);
    assert_eq!(size_of::<Group<'_>>(), 32);
    type Pair = (&'static Key, Vec<&'static Key>);
    assert_eq!([offset_of!(Pair, 0), offset_of!(Pair, 1)], [0, 8]);
    assert_eq!(size_of::<(Stamp, Message<'_>)>(), 40);
    assert_eq!(offset_of!((Stamp, Message<'_>), 1), 16);
    assert_eq!(
        offset_of!((&'static str, &'static Vec<Group<'static>>), 1),
        16
    );
}

fn incoming(key: [u8; 32], items: impl IntoIterator<Item = [u8; 32]>, fill: u8) -> Incoming {
    Incoming {
        items: items
            .into_iter()
            .enumerate()
            .map(|(i, bytes)| Item {
                key: Key(bytes),
                suffix: [fill.wrapping_add(i as u8); 8],
            })
            .collect(),
        opaque: [fill; 376],
        id: Key(key),
    }
}

fn record(out: &mut Liner, blocks: &[Incoming], expected: &mut String) {
    let groups = gather(blocks);
    assert_eq!(groups.len(), blocks.len());
    let mut text = Vec::new();
    for (block, group) in blocks.iter().zip(&groups) {
        let (id, items) = group;
        assert!(std::ptr::eq(*id, &block.id));
        assert_eq!(items.len(), block.items.len());
        let mut keys = Vec::new();
        for (tx, ptr) in block.items.iter().zip(items) {
            assert!(std::ptr::eq(*ptr, &tx.key));
            keys.push(format!("\"{}\"", hex(&tx.key.0)));
        }
        text.push(format!(r#"["{}",[{}]]"#, hex(&block.id.0), keys.join(",")));
    }
    received_at(out, now(), Message((LABEL, &groups)));
    writeln!(expected, r#"["{TIME}",["{LABEL}",[{}]]]"#, text.join(",")).unwrap();
}

#[test]
fn trace_inputs() {
    let data = fs::read_to_string("observed.tsv").unwrap();
    let mut entries = Vec::new();
    let mut names = Vec::new();
    for (i, line) in data.lines().enumerate() {
        let mut fields = line.split('\t');
        let step = fields.next().unwrap();
        let id = decode(fields.next().unwrap());
        let text = fields.next().unwrap();
        assert!(fields.next().is_none());
        let keys = if text == "-" {
            vec![]
        } else {
            text.split(',').map(decode).collect()
        };
        entries.push(incoming(id, keys, i as u8));
        names.push(step.as_bytes()[0]);
    }
    assert_eq!(entries.len(), 47);
    let mut out = sink("recorded.jsonl");
    let mut expected = String::new();
    for block in &entries {
        record(&mut out, std::slice::from_ref(block), &mut expected);
    }
    let mut start = 0;
    for run in names.chunk_by(|a, b| a == b) {
        let end = start + run.len();
        record(&mut out, &entries[start..end], &mut expected);
        start = end;
    }
    record(&mut out, &entries, &mut expected);
    drop(out);
    check("recorded.jsonl", expected, 53);
}

fn key(i: usize) -> [u8; 32] {
    std::array::from_fn(|j| (i.wrapping_mul(31) + j * 13) as u8)
}

#[test]
fn boundaries() {
    let mut out = sink("boundaries.jsonl");
    let mut expected = String::new();
    record(&mut out, &[], &mut expected);
    let counts = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33, 127, 128, 129, 1024,
    ];
    let mut blocks = Vec::new();
    for (n, length) in counts.iter().copied().enumerate() {
        // Repeated identifiers still have distinct storage and sequence positions.
        let block = incoming(key(n % 3), (0..length).map(|i| key(i % 13)), n as u8);
        record(&mut out, std::slice::from_ref(&block), &mut expected);
        blocks.push(block);
    }
    record(&mut out, &blocks, &mut expected);
    blocks.reverse();
    record(&mut out, &blocks, &mut expected);
    let many: Vec<_> = (0..129)
        .map(|i| incoming(key(i % 5), (0..i % 7).map(key), i as u8))
        .collect();
    record(&mut out, &many, &mut expected);
    drop(out);
    check("boundaries.jsonl", expected, counts.len() + 4);
}

#[test]
fn adjacent_fields_are_opaque() {
    let mut input = vec![
        incoming([0; 32], [[9; 32], [9; 32], [255; 32]], 0),
        incoming([255; 32], [], 3),
    ];
    let encode =
        |blocks: &[Incoming]| serde_json::to_vec(&Message((LABEL, &gather(blocks)))).unwrap();
    let expected = encode(&input);
    input[0].opaque.fill(251);
    input[0].items[0].suffix.fill(255);
    assert_eq!(encode(&input), expected);
    input[0].items[1].key.0[31] ^= 1;
    assert_ne!(encode(&input), expected);
    input[0].items[1].key.0[31] ^= 1;
    input[1].id.0[0] ^= 1;
    assert_ne!(encode(&input), expected);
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
    let blocks = [
        incoming(key(0), [], 1),
        incoming(key(0), [key(2)], 2),
        incoming(key(2), [key(2), key(5), key(5), key(7), key(8)], 3),
    ];
    let mut count = 0;
    for n in 0..=blocks.len() {
        let groups = gather(&blocks[..n]);
        let control: Vec<_> = blocks[..n]
            .iter()
            .map(|row| {
                (
                    &row.id,
                    row.items.iter().map(|item| &item.key).collect::<Vec<_>>(),
                )
            })
            .collect();
        count += cuts(&Message((label, &groups)), &(label, control));
    }
    println!("{count} compact output limits");
}
