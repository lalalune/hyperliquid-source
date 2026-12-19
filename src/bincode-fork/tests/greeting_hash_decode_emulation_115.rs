//! The two #115 `GreetingHash` decoders, run end to end on the maps variant, against the crate's
//! `NormalizedGreetingHash`.
//!
//! Rows come from research/work-items/RE-005-i3907-greeting-hash-decode-emulation/verify.py, which
//! interprets 0x2ce1dc0 and 0x582b520 in tools/x86_115.py from the variant tag to the second hash: the
//! tag and hash readers, both signature maps (vector, row reader, sorts, deduplication, ring shrink, tree
//! collector) and the drops of finished maps on a later error all run as target code. The two copies give
//! the same row for every input; this test reads the 0x582b520 rows (`greet_b`) and checks that the
//! 0x2ce1dc0 rows are equal. Each row fixes the result (both containers with the input rows that survive,
//! in order, and both hashes) or the error, the slice cursor, the stored budget and every allocator call.

use bincode_fork::abci::{GreetingHashWith, NormalizedGreetingHash, SignatureMap};
use bincode_fork::de::BlockSignature;
use bincode_fork::{AllowedEnumVariants, Decode, DecodeError, DecoderImpl, SliceReader, standard};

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
    "../../../research/work-items/RE-005-i3907-greeting-hash-decode-emulation/vectors.tsv"
);

type Row = ([u8; 20], BlockSignature);

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The target's notation for a decode error.
fn error_text(e: &DecodeError) -> String {
    match e {
        DecodeError::UnexpectedEnd { additional } => format!("UnexpectedEnd({additional})"),
        DecodeError::LimitExceeded => "LimitExceeded".into(),
        DecodeError::InvalidIntegerType { expected, found } => {
            format!("InvalidIntegerType({},{})", *expected as u8, *found as u8)
        }
        DecodeError::UnexpectedVariant {
            type_name,
            allowed,
            found,
        } => match allowed {
            AllowedEnumVariants::Range { min, max } => {
                format!("UnexpectedVariant({type_name},{found},{min}..={max})")
            }
            other => panic!("allowed {other:?}"),
        },
        other => panic!("unexpected error {other:?}"),
    }
}

fn join(items: impl Iterator<Item = usize>) -> String {
    let v: Vec<String> = items.map(|i| i.to_string()).collect();
    if v.is_empty() { "-".into() } else { v.join(",") }
}

/// Index of the one input row with this key and value; the value encodes the row index.
fn which(rows: &[Row], key: &[u8; 20], value: &BlockSignature) -> usize {
    let hits: Vec<usize> = (0..rows.len())
        .filter(|&i| rows[i].0 == *key && rows[i].1 == *value)
        .collect();
    assert_eq!(hits.len(), 1, "entry matches {} input rows", hits.len());
    hits[0]
}

/// Describes one map in the target's notation (the tree height is a target-only field). The node
/// counts come from dropping the map with the recorder on: every node is freed exactly once.
fn describe(map: SignatureMap, rows: &[Row]) -> String {
    let text = match &map {
        SignatureMap::Small(q) => {
            let (a, b) = q.as_slices();
            assert!(b.is_empty(), "a shrunk ring starts at slot 0");
            format!(
                "ring cap={} head=0 len={}|{}",
                q.capacity(),
                a.len(),
                join(a.iter().map(|(k, v)| which(rows, k, v)))
            )
        }
        SignatureMap::Large(t) => format!(
            "tree len={} leaves=@ internal=@|{}",
            t.len(),
            join(t.iter().map(|(k, v)| which(rows, k, v)))
        ),
    };
    EVENTS.with(|e| e.borrow_mut().clear());
    ON.with(|on| on.set(true));
    drop(map);
    ON.with(|on| on.set(false));
    let freed = EVENTS.with(|e| e.borrow().clone());
    let leaves = freed.iter().filter(|e| *e == "dealloc(1024)").count();
    let internal = freed.iter().filter(|e| *e == "dealloc(1120)").count();
    text.replacen("leaves=@", &format!("leaves={leaves}"), 1)
        .replacen("internal=@", &format!("internal={internal}"), 1)
}

/// Decodes the row with the crate. Returns the description (or error text), the decoder for the cursor
/// and budget checks, and the allocator calls made during the decode.
fn run(
    input: &'static [u8],
    limit: Option<u64>,
) -> (
    Result<String, String>,
    DecoderImpl<SliceReader<'static>>,
    Vec<String>,
) {
    let mut d = match limit {
        None => DecoderImpl::new(SliceReader::new(input), standard()),
        Some(n) => DecoderImpl::new(SliceReader::new(input), standard().with_limit_bytes(n)),
    };
    EVENTS.with(|e| e.borrow_mut().clear());
    LIVE.with(|l| l.borrow_mut().clear());
    ON.with(|on| on.set(true));
    let got = NormalizedGreetingHash::decode(&mut d);
    ON.with(|on| on.set(false));
    let events = EVENTS.with(|e| e.borrow().clone());
    let mut sizes: Vec<usize> = LIVE.with(|l| l.borrow().values().copied().collect());
    sizes.sort_unstable();
    let live = if sizes.is_empty() {
        "-".to_string()
    } else {
        join(sizes.into_iter())
    };
    let text = match got {
        Err(e) => Err(error_text(&e)),
        Ok(GreetingHashWith::Maps {
            first,
            left,
            right,
            last,
        }) => {
            // The input rows of both maps, in wire order, identify the surviving entries.
            let raw = &mut DecoderImpl::new(SliceReader::new(input), standard());
            raw.read_u32().unwrap();
            let _: [u8; 32] = Decode::decode(raw).unwrap();
            let mut rows = Vec::<Row>::decode(raw).unwrap();
            rows.extend(Vec::<Row>::decode(raw).unwrap());
            Ok(format!(
                "first={} left={} right={} last={} live={live}",
                to_hex(&first),
                describe(left, &rows),
                describe(right, &rows),
                to_hex(&last)
            ))
        }
        Ok(_) => panic!("not the maps variant"),
    };
    (text, d, events)
}

/// The target prints each tree's height; the crate's map does not expose it.
fn without_height(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("tree height=") {
        out.push_str(&rest[..at]);
        out.push_str("tree ");
        rest = rest[at + "tree height=".len()..].split_once(' ').unwrap().1;
    }
    out.push_str(rest);
    out
}

#[test]
fn greeting_hash_maps_match_node115_both_copies() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "decoder\tkind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tcalls"
    );
    let all: Vec<&str> = lines.collect();
    let copy = |name: &str| -> Vec<&str> {
        all.iter()
            .filter_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix('\t')))
            .collect()
    };
    let (a, b) = (copy("greet_a"), copy("greet_b"));
    assert_eq!(a.len() + b.len(), all.len());
    assert_eq!(a, b, "the 0x2ce1dc0 and 0x582b520 rows differ");
    let mut seen = BTreeMap::<String, usize>::new();
    for line in b {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "{line}");
        let input: &'static [u8] = Box::leak(hex(f[1]).into_boxed_slice());
        let limit = (f[2] != "-").then(|| f[2].parse().unwrap());
        let (got, d, events) = run(input, limit);
        let target: Vec<&str> = if f[8] == "-" {
            vec![]
        } else {
            f[8].split(';').collect()
        };
        match f[4] {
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
                let handler = if f[0].starts_with("refuse_leaf") {
                    "handle_alloc_error"
                } else {
                    "handle_error"
                };
                assert_eq!(*last, format!("{handler}(8,{size})"), "{line}");
                *seen.entry("refused".into()).or_default() += 1;
                continue;
            }
            "ok" => assert_eq!(
                got.unwrap_or_else(|e| panic!("{line}: {e}")),
                without_height(f[5]),
                "{line}"
            ),
            "err" => assert_eq!(got.err().as_deref(), Some(f[5]), "{line}"),
            other => panic!("status {other}"),
        }
        assert_eq!(events, target, "calls {line}");
        let consumed: usize = f[6].parse().unwrap();
        assert_eq!(
            d.reader().remaining().len(),
            input.len() - consumed,
            "cursor {line}"
        );
        assert_eq!(d.bytes_read().to_string(), f[7], "budget {line}");
        *seen.entry(f[4].to_string()).or_default() += 1;
    }
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(" "), COUNTS);
}

const COUNTS: &str = "err=573 ok=19 refused=5";
