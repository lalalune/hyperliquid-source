//! Both #115 block-header decoders, 0x2cdc130 and 0x59d5ea0, run end to end from wire bytes, against
//! `decode_header_2cdc130`.
//!
//! Rows come from research/work-items/RE-005-i3907-block-header-emulation/verify.py, which interprets the two
//! bodies and everything they call in tools/x86_115.py. Each row fixes the result (hash vector, timestamp, vote
//! containers with capacity and surviving rows), the error, the slice cursor, the stored budget and every
//! allocator call in order, including the frees of earlier fields when a later one fails.

use bincode_fork::{
    decode_header_2cdc130, CertificateMap, CertificateTail, Configuration, DecodeError, DecoderImpl,
    Header2cdc130, SliceReader, TimedTail,
};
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

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-block-header-emulation/vectors.tsv");

/// B-tree node sizes of the QC vote map and the timeout vote map (leaf, internal).
const NODES: [usize; 4] = [1024, 1120, 1112, 1208];

/// An input column: hex bytes, `-` for none, or `^N` for the first N bytes of the last input written in full.
fn input_of(s: &str, last: &mut Vec<u8>) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    if let Some(n) = s.strip_prefix('^') {
        return last[..n.parse().unwrap()].to_vec();
    }
    *last = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
    last.clone()
}

fn short(b: &[u8]) -> String {
    if b.iter().all(|x| *x == b[0]) {
        format!("{:02x}*", b[0])
    } else {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

fn error(e: &DecodeError) -> String {
    match e {
        DecodeError::UnexpectedEnd { additional } => format!("UnexpectedEnd({additional})"),
        DecodeError::LimitExceeded => "LimitExceeded".into(),
        DecodeError::InvalidIntegerType { expected, found } => {
            format!("InvalidIntegerType({},{})", *expected as u8, *found as u8)
        }
        DecodeError::UnexpectedVariant { type_name, found, .. } => format!("UnexpectedVariant({type_name},{found})"),
        DecodeError::OtherString(text) => format!("OtherString({text})"),
        other => panic!("unexpected error {other:?}"),
    }
}

/// The generator's vote number, checked against every field of the surviving row.
fn vote(tail: &CertificateTail) -> u64 {
    let idx = tail.first[0];
    assert_eq!(tail.first, [idx, 0xfa, idx * 3 & 0xff, 1]);
    assert_eq!(tail.second, [0, 0x77, idx >> 8, 0xf0]);
    assert_eq!(u64::from(tail.trailing), 0x1b + (idx & 0x3f));
    idx
}

fn timed(t: &TimedTail) -> u64 {
    let idx = vote(&t.tail);
    assert_eq!(t.word, 0x1000 + idx);
    idx
}

fn map<T>(m: &CertificateMap<T>, row: impl Fn(&T) -> u64) -> String {
    let entry = |k: &[u8; 20], v: &T| {
        assert_eq!(k[..19], [0x42; 19]);
        format!("{:x}:{}", k[19], row(v))
    };
    match m {
        CertificateMap::Small(q) => {
            assert!(q.as_slices().1.is_empty());
            let rows: Vec<String> = q.iter().map(|(k, v)| entry(k, v)).collect();
            format!("ring{}/{}({})", q.len(), q.capacity(), rows.join(","))
        }
        CertificateMap::Large(t) => {
            let rows: Vec<String> = t.iter().map(|(k, v)| entry(k, v)).collect();
            format!("tree{}({})", t.len(), rows.join(","))
        }
    }
}

fn qc(words: &[u64; 5], hash: &[u8; 32], votes: &CertificateMap<CertificateTail>) -> String {
    let words: Vec<String> = words.iter().map(|w| format!("{w:x}")).collect();
    format!("qc{{{} {} votes={}}}", words.join(","), short(hash), map(votes, vote))
}

/// The timestamp words this crate keeps in wire form: (seconds of day, nanoseconds). The packed date is
/// compared by the bincode-fork test over the same rows.
fn describe(h: &Header2cdc130) -> String {
    let (p, start) = (&h.parent, &h.parent.prefix.header);
    let hashes: Vec<String> = start.prefix.words.iter().map(|x| short(x)).collect();
    let main = qc(&p.prefix.certificate_words, &p.prefix.certificate_bytes, &p.certificate);
    let parent = match (&p.timed, p.prefix.timeout_word) {
        (None, None) => main,
        (Some(votes), Some(word)) => format!(
            "tc{{{word:x} {main} votes={}}} extra={}",
            map(votes, timed),
            h.timeout_qc.as_ref().map_or("-".into(), |q| qc(&q.words, &q.bytes, &q.certificate))
        ),
        _ => panic!("timeout word without votes"),
    };
    format!(
        "addr={} hashes={}/{}[{}] sod={} ns={} parent={parent}",
        short(&start.prefix.first),
        start.prefix.words.len(),
        start.prefix.words.capacity(),
        hashes.join(","),
        start.seconds.rem_euclid(86400),
        start.nanoseconds
    )
}

/// Drop the target's `date=` word, which this crate does not compute.
fn without_date(text: &str) -> String {
    match text.split_once(" date=") {
        Some((a, b)) => format!("{a} {}", b.split_once(' ').unwrap().1),
        None => text.into(),
    }
}

/// The target formats its time error inside one recorded call. The crate's `format!` makes its own allocator
/// calls there, so the calls before and after that point are compared.
fn same_calls(got: &[String], target: &[&str]) -> bool {
    match target.iter().position(|c| *c == "format") {
        None => got == target,
        Some(at) => {
            let after = &target[at + 1..];
            got.len() > at + after.len() && got[..at] == target[..at] && got[got.len() - after.len()..] == *after
        }
    }
}

#[test]
fn block_header_matches_both_node115_decoders_and_their_allocations() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "kind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tcalls"
    );
    let mut seen = BTreeMap::<String, usize>::new();
    let mut different = Vec::new();
    let mut last = Vec::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "{line}");
        let input = input_of(f[1], &mut last);
        let mut d = DecoderImpl {
            reader: SliceReader { slice: &input },
            config: Configuration { limit: f[2].parse().ok() },
            bytes_read: 0,
        };
        EVENTS.with(|e| e.borrow_mut().clear());
        LIVE.with(|l| l.borrow_mut().clear());
        ON.with(|on| on.set(true));
        let got = decode_header_2cdc130(&mut d);
        ON.with(|on| on.set(false));
        let events = EVENTS.with(|e| e.borrow().clone());
        let target: Vec<&str> = if f[8] == "-" { vec![] } else { f[8].split(';').collect() };
        *seen.entry(f[4].to_string()).or_default() += 1;
        if f[4] == "noreturn" {
            // The target's allocator refused its last listed request. Check that the crate made the same calls up
            // to and including that request, and that the handler got its size with align 8 (hash vector: 1).
            let (last, before) = target.split_last().unwrap();
            assert!(got.is_ok(), "{line}");
            let size: usize =
                before.last().unwrap().rsplit(['(', '>']).next().unwrap().trim_end_matches(')').parse().unwrap();
            let handler = if NODES.contains(&size) { "handle_alloc_error" } else { "handle_error" };
            let align = if before.len() == 1 { 1 } else { 8 };
            if events[..before.len()] != *before || *last != format!("{handler}({align},{size})") {
                different.push(format!("{} refuse {}: {events:?} != {}", f[0], f[3], f[8]));
            }
            continue;
        }
        let (status, output) = match &got {
            Ok(h) => ("ok", describe(h)),
            Err(e) => ("err", error(e)),
        };
        let consumed = (input.len() - d.reader.slice.len()).to_string();
        let result = [status, &output, &consumed, &d.bytes_read.to_string()].join("\t");
        let expected = without_date(&f[4..8].join("\t"));
        if result != expected {
            different.push(format!("{} limit {}: {result} != {expected}", f[0], f[2]));
        } else if !same_calls(&events, &target) {
            different.push(format!("{} limit {} calls: {} != {}", f[0], f[2], events.join(";"), f[8]));
        }
    }
    assert!(
        different.is_empty(),
        "{} rows differ, first: {:#?}",
        different.len(),
        &different[..different.len().min(5)]
    );
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(", "), COUNTS);
}

const COUNTS: &str = "err=1868, noreturn=36, ok=163";
