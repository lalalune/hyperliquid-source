//! The #115 Option<HeartbeatSnapshot> decoder 0x232b210, run end to end from wire bytes, against the crate.
//!
//! Rows come from research/work-items/RE-005-i3907-heartbeat-decode-emulation/verify.py, which interprets
//! 0x232b210 -> 0x2702800 -> 0x2cf04a0 (stakes 0x2707930 with map 0x2dd27c0 and set 0x232b4e0, then the
//! optional set 0x232b4e0) -> trailing vector 0x232cb60 and map 0x2db0090 in tools/x86_115.py. Each row fixes
//! the result (which options are present, each set's keys and each map's container and entries, in iteration
//! order, and the live allocation sizes), the error, the slice cursor, the stored budget and every allocator
//! call in order, including the frees of earlier fields when a later one fails.

use bincode_fork::de::heartbeat::{HeartbeatSnapshot, Validator, ValidatorMap};
use bincode_fork::{DecodeError, DecoderImpl, SliceReader, standard};

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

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
    "../../../research/work-items/RE-005-i3907-heartbeat-decode-emulation/vectors.tsv"
);

/// B-tree node sizes: the set's ([u8; 20] keys) and the map's ([u8; 20] -> u64).
const NODES: [usize; 4] = [232, 328, 320, 416];

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn error(e: &DecodeError) -> String {
    match e {
        DecodeError::UnexpectedEnd { additional } => format!("UnexpectedEnd({additional})"),
        DecodeError::LimitExceeded => "LimitExceeded".into(),
        DecodeError::InvalidIntegerType { expected, found } => {
            format!("InvalidIntegerType({},{})", *expected as u8, *found as u8)
        }
        DecodeError::UnexpectedVariant {
            type_name, found, ..
        } => format!("UnexpectedVariant({type_name},{found})"),
        other => panic!("unexpected error {other:?}"),
    }
}

fn key(k: &Validator) -> String {
    if k[..19] == [0x42; 19] {
        format!("{:02x}", k[19])
    } else {
        k.iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn set(s: &BTreeSet<Validator>) -> String {
    format!("{{{}}}", s.iter().map(key).collect::<Vec<_>>().join(","))
}

fn map(m: &ValidatorMap) -> String {
    match m {
        ValidatorMap::Small(q) => {
            // A ring built from a vector starts at slot 0: everything is in the front slice.
            let (front, back) = q.as_slices();
            assert!(back.is_empty());
            let rows: Vec<String> = front.iter().map(|r| format!("{}:{:x}", key(&r.0), r.1)).collect();
            format!("ring cap={} len={} {{{}}}", q.capacity(), q.len(), rows.join(","))
        }
        ValidatorMap::Large(t) => {
            let rows: Vec<String> = t.iter().map(|(k, v)| format!("{}:{v:x}", key(k))).collect();
            format!("tree len={} {{{}}}", t.len(), rows.join(","))
        }
    }
}

fn live() -> String {
    let mut sizes: Vec<usize> = LIVE.with(|l| l.borrow().values().copied().collect());
    sizes.sort_unstable();
    if sizes.is_empty() {
        "-".into()
    } else {
        sizes.iter().map(usize::to_string).collect::<Vec<_>>().join(",")
    }
}

/// The crate's result in the target's notation: (status, output).
fn describe(got: &Result<Option<HeartbeatSnapshot>, DecodeError>) -> (&'static str, String) {
    match got {
        Err(e) => ("err", error(e)),
        Ok(None) => ("none", "-".into()),
        Ok(Some(s)) => {
            let sset = s.validators.as_ref().map_or("-".into(), set);
            let stakes = s
                .stakes
                .as_ref()
                .map_or("-".into(), |st| format!("{}/{}", map(&st.values), set(&st.validators)));
            (
                "some",
                format!("set={sset} stakes={stakes} trailing={} live={}", map(&s.trailing), live()),
            )
        }
    }
}

#[test]
fn heartbeat_snapshot_matches_node115_result_cursor_budget_and_allocations() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "kind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tcalls"
    );
    let mut seen = BTreeMap::<&str, usize>::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "{line}");
        let input = hex(f[1]);
        let mut d = match f[2] {
            "-" => DecoderImpl::new(SliceReader::new(&input), standard()),
            n => DecoderImpl::new(
                SliceReader::new(&input),
                standard().with_limit_bytes(n.parse().unwrap()),
            ),
        };
        EVENTS.with(|e| e.borrow_mut().clear());
        LIVE.with(|l| l.borrow_mut().clear());
        ON.with(|on| on.set(true));
        let got = HeartbeatSnapshot::decode_optional(&mut d);
        ON.with(|on| on.set(false));
        let (status, output) = describe(&got);
        let events = EVENTS.with(|e| e.borrow().clone());
        let target: Vec<&str> = if f[8] == "-" { vec![] } else { f[8].split(';').collect() };
        if f[4] == "noreturn" {
            // The target's allocator refused its last listed request. Rust would abort in
            // handle_alloc_error; instead check that the crate made the same calls up to and
            // including that request, and that the handler got its size with align 8.
            let (last, before) = target.split_last().unwrap();
            assert!(got.is_ok(), "{line}");
            assert_eq!(&events[..before.len()], before, "calls {line}");
            let size: usize = before
                .last()
                .unwrap()
                .rsplit(['(', '>'])
                .next()
                .unwrap()
                .trim_end_matches(')')
                .parse()
                .unwrap();
            // 0x141e251 takes B-tree nodes, 0x141e264 vector and ring buffers; both (align, size).
            let handler = if NODES.contains(&size) { "handle_alloc_error" } else { "handle_error" };
            assert_eq!(*last, format!("{handler}(8,{size})"), "{line}");
            *seen.entry("noreturn").or_default() += 1;
            drop(got);
            continue;
        }
        assert_eq!((status, output.as_str()), (f[4], f[5]), "{line}");
        assert_eq!(events, target, "calls {line}");
        let consumed: usize = f[6].parse().unwrap();
        assert_eq!(d.reader().remaining().len(), input.len() - consumed, "cursor {line}");
        assert_eq!(d.bytes_read().to_string(), f[7], "budget {line}");
        *seen.entry(f[4]).or_default() += 1;
        drop(got);
    }
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(" "), COUNTS);
}

const COUNTS: &str = "err=664 none=1 noreturn=23 some=60";
