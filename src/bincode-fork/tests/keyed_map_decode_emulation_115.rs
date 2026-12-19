//! The two #115 keyed-map decoders, run end to end from wire bytes, against the crate's maps.
//!
//! Rows come from research/work-items/RE-005-i3907-keyed-map-decode-emulation/verify.py, which interprets
//! 0x2dd25f0 (`SignatureMap`: 96-byte `([u8; 20], BlockSignature)` rows) and 0x2dd27c0 (`ValidatorMap`:
//! 32-byte `([u8; 20], u64)` rows) in tools/x86_115.py: the vector and element readers, both sorts, the
//! in-place deduplication, the ring shrink and the B-tree collector all run as target code. Each row fixes
//! the container (ring or tree, capacity, which input rows survive and in what order), the slice cursor,
//! the stored budget and every allocator call in order.

use bincode_fork::abci::SignatureMap;
use bincode_fork::de::BlockSignature;
use bincode_fork::de::heartbeat::ValidatorMap;
use bincode_fork::{Decode, DecodeError, DecoderImpl, SliceReader, standard};

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

/// Records allocator calls on this thread while `ON` is set, in the target's notation.
struct Recording;

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
    static EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static LIVE: RefCell<BTreeMap<usize, usize>> = const { RefCell::new(BTreeMap::new()) };
}

fn record(event: impl FnOnce() -> String, live: impl FnOnce(&mut BTreeMap<usize, usize>)) {
    let _ = ON.try_with(|on| {
        if on.get() {
            on.set(false); // the bookkeeping below allocates
            EVENTS.with(|e| e.borrow_mut().push(event()));
            LIVE.with(|l| live(&mut l.borrow_mut()));
            on.set(true);
        }
    });
}

unsafe impl GlobalAlloc for Recording {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        record(
            || format!("malloc({})", layout.size()),
            |l| {
                l.insert(p as usize, layout.size());
            },
        );
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record(
            || format!("dealloc({})", layout.size()),
            |l| {
                l.remove(&(ptr as usize));
            },
        );
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        record(
            || format!("realloc({}->{new_size})", layout.size()),
            |l| {
                l.remove(&(ptr as usize));
                l.insert(p as usize, new_size);
            },
        );
        p
    }
}

#[global_allocator]
static ALLOC: Recording = Recording;

const ROWS: &str = include_str!(
    "../../../research/work-items/RE-005-i3907-keyed-map-decode-emulation/vectors.tsv"
);

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn error(text: &str) -> DecodeError {
    match text.split_once('(') {
        Some(("UnexpectedEnd", n)) => DecodeError::UnexpectedEnd {
            additional: n.trim_end_matches(')').parse().unwrap(),
        },
        None if text == "LimitExceeded" => DecodeError::LimitExceeded,
        _ => panic!("unexpected error text {text}"),
    }
}

/// Index of the one input row with this key and value; the value encodes the row index.
fn which<V: PartialEq>(rows: &[([u8; 20], V)], key: &[u8; 20], value: &V) -> usize {
    let hits: Vec<usize> = (0..rows.len())
        .filter(|&i| rows[i].0 == *key && rows[i].1 == *value)
        .collect();
    assert_eq!(hits.len(), 1, "entry matches {} input rows", hits.len());
    hits[0]
}

fn join(items: impl Iterator<Item = usize>) -> String {
    let v: Vec<String> = items.map(|i| i.to_string()).collect();
    if v.is_empty() {
        "-".into()
    } else {
        v.join(",")
    }
}

/// The target's description of a ring: `ring cap=C head=H len=L live=SIZES|INDICES`.
fn ring<'a, V: PartialEq + 'a>(
    cap: usize,
    slices: (&'a [([u8; 20], V)], &'a [([u8; 20], V)]),
    rows: &[([u8; 20], V)],
    live: &str,
) -> String {
    // A shrunk ring starts at slot 0: everything is in the front slice.
    assert!(slices.1.is_empty());
    let len = slices.0.len();
    format!(
        "ring cap={cap} head=0 len={len} live={live}|{}",
        join(slices.0.iter().map(|(k, v)| which(rows, k, v)))
    )
}

fn live(leaf: usize, internal: usize) -> (String, usize, usize) {
    let mut sizes: Vec<usize> = LIVE.with(|l| l.borrow().values().copied().collect());
    sizes.sort_unstable();
    let leaves = sizes.iter().filter(|&&s| s == leaf).count();
    let internals = sizes.iter().filter(|&&s| s == internal).count();
    let text = if sizes.is_empty() {
        "-".into()
    } else {
        sizes
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    (text, leaves, internals)
}

/// Decodes the row with the crate and describes the result in the target's notation.
/// Returns the description (or error) and the decoder for the cursor and budget checks.
fn run(
    map: &str,
    input: &'static [u8],
    limit: Option<u64>,
) -> (
    Result<String, DecodeError>,
    DecoderImpl<SliceReader<'static>>,
    Vec<String>,
) {
    let mut d = match limit {
        None => DecoderImpl::new(SliceReader::new(input), standard()),
        Some(n) => DecoderImpl::new(SliceReader::new(input), standard().with_limit_bytes(n)),
    };
    EVENTS.with(|e| e.borrow_mut().clear());
    LIVE.with(|l| l.borrow_mut().clear());
    let (sig, u64s) = match map {
        "sig_map" => {
            ON.with(|on| on.set(true));
            let got = SignatureMap::decode(&mut d);
            ON.with(|on| on.set(false));
            (Some(got), None)
        }
        "u64_map" => {
            ON.with(|on| on.set(true));
            let got = ValidatorMap::decode(&mut d);
            ON.with(|on| on.set(false));
            (None, Some(got))
        }
        other => panic!("map {other}"),
    };
    let events = EVENTS.with(|e| e.borrow().clone());
    let raw = &mut DecoderImpl::new(SliceReader::new(input), standard());
    let text = if let Some(got) = sig {
        got.map(|m| {
            let rows = Vec::<([u8; 20], BlockSignature)>::decode(raw).unwrap();
            let (live, leaves, internal) = live(1024, 1120);
            match &m {
                SignatureMap::Small(q) => ring(q.capacity(), q.as_slices(), &rows, &live),
                SignatureMap::Large(t) => format!(
                    "tree len={} leaves={leaves} internal={internal} live={live}|{}",
                    t.len(),
                    join(t.iter().map(|(k, v)| which(&rows, k, v)))
                ),
            }
        })
    } else {
        u64s.unwrap().map(|m| {
            let rows: Vec<([u8; 20], u64)> = Vec::<([u8; 20], u64)>::decode(raw).unwrap();
            let (live, leaves, internal) = live(320, 416);
            match &m {
                ValidatorMap::Small(q) => {
                    let (a, b) = q.as_slices();
                    let a: Vec<([u8; 20], u64)> = a.iter().map(|r| (r.0, r.1)).collect();
                    let b: Vec<([u8; 20], u64)> = b.iter().map(|r| (r.0, r.1)).collect();
                    ring(q.capacity(), (&a, &b), &rows, &live)
                }
                ValidatorMap::Large(t) => format!(
                    "tree len={} leaves={leaves} internal={internal} live={live}|{}",
                    t.len(),
                    join(t.iter().map(|(k, v)| which(&rows, k, v)))
                ),
            }
        })
    };
    (text, d, events)
}

/// The target prints the tree height too; the crate's map does not expose it.
fn without_height(text: &str) -> String {
    match text.strip_prefix("tree height=") {
        Some(rest) => format!("tree {}", rest.split_once(' ').unwrap().1),
        None => text.to_string(),
    }
}

#[test]
fn keyed_maps_match_node115_container_order_cursor_budget_and_allocations() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "map\tkind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tcalls"
    );
    let mut seen = BTreeMap::<String, usize>::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 10, "{line}");
        let input: &'static [u8] = Box::leak(hex(f[2]).into_boxed_slice());
        let limit = (f[3] != "-").then(|| f[3].parse().unwrap());
        let (got, d, events) = run(f[0], input, limit);
        let target: Vec<&str> = if f[9] == "-" {
            vec![]
        } else {
            f[9].split(';').collect()
        };
        match f[5] {
            "noreturn" => {
                // The target's allocator refused its last listed request. Rust would abort in
                // handle_alloc_error; instead check that the crate made the same calls up to and
                // including that request, and that the handler got its size with align 8.
                let (last, before) = target.split_last().unwrap();
                assert!(got.is_ok(), "{line}");
                assert_eq!(&events[..before.len()], before, "calls {line}");
                let size = before
                    .last()
                    .unwrap()
                    .rsplit(['(', '>'])
                    .next()
                    .unwrap()
                    .trim_end_matches(')');
                // 0x141e264 (RawVec buffers) and 0x141e251 (tree nodes) both take (align, size).
                let handler = if f[1] == "refuse_leaf" {
                    "handle_alloc_error"
                } else {
                    "handle_error"
                };
                assert_eq!(*last, format!("{handler}(8,{size})"), "{line}");
                *seen.entry(format!("{}_refused", f[0])).or_default() += 1;
                continue;
            }
            "ok" => {
                let text = got.unwrap_or_else(|e| panic!("{line}: {e:?}"));
                assert_eq!(text, without_height(f[6]), "{line}");
            }
            "err" => assert_eq!(got.err(), Some(error(f[6])), "{line}"),
            other => panic!("status {other}"),
        }
        assert_eq!(events, target, "calls {line}");
        let consumed: usize = f[7].parse().unwrap();
        assert_eq!(
            d.reader().remaining().len(),
            input.len() - consumed,
            "cursor {line}"
        );
        assert_eq!(d.bytes_read().to_string(), f[8], "budget {line}");
        *seen.entry(f[0].to_string()).or_default() += 1;
    }
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(" "), COUNTS);
}

const COUNTS: &str = "sig_map=76 sig_map_refused=4 u64_map=76 u64_map_refused=4";
