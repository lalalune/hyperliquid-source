//! The two #115 `GreetingHash` decoders, run end to end on variants 0 (`Signatures`) and 2 (`Fixed`),
//! against the crate's `NormalizedGreetingHash`.
//!
//! Rows come from research/work-items/RE-005-i3907-greeting-hash-variants-emulation/verify.py, which
//! interprets 0x2ce1dc0 and 0x582b520 in tools/x86_115.py from the variant tag on: the tag and hash
//! readers, both vectors of signatures (including the growth past the 1 MiB preallocation), the drop of
//! finished vectors on a later error, the three records and the box all run as target code. The two
//! copies give the same row for every input; this test reads the 0x582b520 rows (`greet_b`) and checks
//! that the 0x2ce1dc0 rows are equal. Each row fixes the result (both vectors with the input signatures
//! they hold, in order, and both hashes; or the three records) or the error, the slice cursor, the
//! stored budget and every allocator call.
//!
//! Signatures and records are identified by regenerating the inputs from their index (`signature`,
//! `record_body`), independently of the decoder under test.

use bincode_fork::abci::{GreetingHashWith, NormalizedGreetingHash};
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
    "../../../research/work-items/RE-005-i3907-greeting-hash-variants-emulation/vectors.tsv"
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

/// Input signature `idx` as verify.py builds it: every varint width appears among the limbs.
fn signature(idx: u64) -> BlockSignature {
    BlockSignature {
        limbs: [
            idx,
            0xFA,
            0xFB + idx,
            0x10000 + idx,
            (1 << 32) | idx,
            0,
            (idx * 7) & 0xFF,
            u64::MAX - idx,
        ],
        recovery: ((0x1B + idx) & 0xFF) as u8,
    }
}

/// The 2,048 bytes of input record `idx` as verify.py builds them.
fn record_body(idx: usize) -> [u8; 2048] {
    core::array::from_fn(|i| ((i * (2 * idx + 3)) + 0x40 * idx + (i >> 8)) as u8)
}

/// One vector in the target's notation. `uniform` inputs (the growth row) hold only zero signatures.
fn vector(v: &Vec<BlockSignature>, uniform: bool) -> String {
    let body = if uniform {
        let zero = BlockSignature {
            limbs: [0; 8],
            recovery: 0,
        };
        assert!(v.iter().all(|s| *s == zero));
        format!("u*{}", v.len())
    } else {
        let ids: Vec<String> = v
            .iter()
            .map(|s| {
                let hits: Vec<u64> = (0..64).filter(|&i| signature(i) == *s).collect();
                assert_eq!(hits.len(), 1, "signature matches {} inputs", hits.len());
                hits[0].to_string()
            })
            .collect();
        if ids.is_empty() { "-".into() } else { ids.join(",") }
    };
    if v.is_empty() {
        return format!("cap={} len=0|-", v.capacity());
    }
    format!("cap={} len={}|{body}", v.capacity(), v.len())
}

/// Decodes the row with the crate. Returns the description (or error text), the decoder for the cursor
/// and budget checks, and the allocator calls made during the decode.
fn run(
    input: &'static [u8],
    limit: Option<u64>,
    uniform: bool,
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
        sizes
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    let text = match got {
        Err(e) => Err(error_text(&e)),
        Ok(GreetingHashWith::Signatures {
            first,
            left,
            right,
            last,
        }) => Ok(format!(
            "signatures first={} left={} right={} last={} live={live}",
            to_hex(&first),
            vector(&left, uniform),
            vector(&right, uniform),
            to_hex(&last)
        )),
        Ok(GreetingHashWith::Fixed(parts)) => {
            let ids: Vec<String> = parts
                .iter()
                .map(|r| {
                    let hits: Vec<usize> = (0..3).filter(|&k| record_body(k) == r.bytes).collect();
                    assert_eq!(hits.len(), 1, "record matches {} inputs", hits.len());
                    hits[0].to_string()
                })
                .collect();
            let fields: Vec<String> = parts
                .iter()
                .map(|r| format!("{:x}:{:x}", r.fields[0], r.fields[1]))
                .collect();
            Ok(format!(
                "fixed records={} fields={} live={live}",
                ids.join(","),
                fields.join(",")
            ))
        }
        Ok(GreetingHashWith::Maps { .. }) => panic!("the maps variant is covered elsewhere"),
    };
    (text, d, events)
}

#[test]
fn greeting_hash_signatures_and_fixed_match_node115_both_copies() {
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
        let uniform = f[0].ends_with("grow");
        let (got, d, events) = run(input, limit, uniform);
        let target: Vec<&str> = if f[8] == "-" {
            vec![]
        } else {
            f[8].split(';').collect()
        };
        match f[4] {
            "noreturn" => {
                // The target's allocator refused its last listed request. Rust would abort; instead
                // check that the crate made the same calls up to and including that request, and that
                // the handler got its size with align 8: RawVec buffers reach 0x141e264
                // (`handle_error`), the box reaches 0x141e251 (`handle_alloc_error`).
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
                let handler = if f[0] == "refuse_box" {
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
                f[5],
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

const COUNTS: &str = "err=532 ok=15 refused=4";
