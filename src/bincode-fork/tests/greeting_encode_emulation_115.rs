//! The two #115 `AbciStreamGreeting` encoders, run end to end on values the #115 decoders built,
//! against the crate's `AbciStreamGreeting::encode`.
//!
//! Rows come from research/work-items/RE-005-i3907-greeting-encode-emulation/verify.py. For each wire
//! input it interprets the copy's outer decoder (0x2ceaf00 or 0x5821aa0) and then either the two-pass
//! `encode_to_vec` wrapper (0x232b860: size 0x2cd6aa0, write 0x2cd6de0; 0x58238a0: size 0x58200f0, write
//! 0x5820410) or the writer alone on an empty `Vec` (`grow`). Both copies give the same row for every
//! input; this test reads the `enc_b` rows and checks that the `enc_a` rows are equal. Each row fixes the
//! written bytes (`=input` when they equal the wire input), the final capacity and length, and every
//! allocator call of the encode phase.
//!
//! The crate decodes the same input, applies `normalize_maps` (the #115 decoders sort and deduplicate
//! both signature maps before the encoder sees them) and encodes it with `encode_to_vec` or with a
//! `VecWriter` that starts empty. `rotated(l,r)` rows move the live rows of a decoded ring map so that
//! its head is `l` (left map) or `r` (right map) and the rows wrap around the buffer, in the same
//! order; the crate's value is the same logical map, so it must give the same bytes and calls.

use bincode_fork::abci::AbciStreamGreeting;
use bincode_fork::{
    Encode, EncoderImpl, VecWriter, decode_from_slice, encode_size, encode_to_vec, standard,
};

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

/// Records allocator calls on this thread while `ON` is set, in the target's notation.
struct Recording;

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
    static EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn record(event: impl FnOnce() -> String) {
    let _ = ON.try_with(|on| {
        if on.get() {
            on.set(false); // the bookkeeping below allocates
            EVENTS.with(|e| e.borrow_mut().push(event()));
            on.set(true);
        }
    });
}

unsafe impl GlobalAlloc for Recording {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(|| format!("malloc({})", layout.size()));
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record(|| format!("dealloc({})", layout.size()));
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(|| format!("realloc({}->{new_size})", layout.size()));
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: Recording = Recording;

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-greeting-encode-emulation/vectors.tsv");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn recorded<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    EVENTS.with(|e| e.borrow_mut().clear());
    ON.with(|on| on.set(true));
    let out = f();
    ON.with(|on| on.set(false));
    (out, EVENTS.with(|e| e.take()))
}

/// Encode the value as the row's mode does; returns the output vector and the allocator calls.
fn encode(value: &AbciStreamGreeting, mode: &str) -> (Vec<u8>, Vec<String>) {
    recorded(|| match mode {
        "two-pass" => encode_to_vec(value, standard()).unwrap(),
        "grow" => {
            let mut e = EncoderImpl::new(VecWriter::new(), standard());
            value.encode(&mut e).unwrap();
            e.into_writer().into_inner()
        }
        other => panic!("mode {other}"),
    })
}

#[test]
fn abci_stream_greeting_encoders_match_node115_both_copies() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "copy\tcase\tkind\tmode\trefuse\tinput\tstatus\tcap\tlen\toutput\tdecode_calls\tcalls"
    );
    let all: Vec<&str> = lines.collect();
    let copy = |name: &str| -> Vec<&str> {
        all.iter()
            .filter_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix('\t')))
            .collect()
    };
    let (a, b) = (copy("enc_a"), copy("enc_b"));
    assert_eq!(a.len() + b.len(), all.len());
    assert_eq!(a, b, "the 0x232b860 and 0x58238a0 rows differ");
    let mut seen = BTreeMap::<String, usize>::new();
    for line in b {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 11, "{line}");
        let input = hex(f[4]);
        let (mut value, used) = decode_from_slice::<AbciStreamGreeting>(&input, standard())
            .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        assert_eq!(used, input.len(), "{line}");
        if let AbciStreamGreeting::Kind0 { hash, .. } = &mut value {
            hash.normalize_maps();
        }
        let (bytes, events) = encode(&value, f[2]);
        let cap = bytes.capacity();
        let target: Vec<&str> = f[10].split(';').collect();
        if f[5].starts_with("noreturn") {
            // The target refused its last allocation request and reached 0x141e264 (RawVec
            // `handle_error`, align 1). Rust would abort there; check that it makes the same calls up to
            // and including that request.
            let (last, before) = target.split_last().unwrap();
            assert_eq!(f[5], "noreturn:handle_error", "{line}");
            assert_eq!(&events[..before.len()], before, "calls {line}");
            let size = before
                .last()
                .unwrap()
                .rsplit(['(', '>'])
                .next()
                .unwrap()
                .trim_end_matches(')');
            assert_eq!(*last, format!("handle_error(1,{size})"), "{line}");
            *seen.entry(format!("{}:refused", f[2])).or_default() += 1;
            continue;
        }
        assert_eq!(f[5], "ok", "{line}");
        let want = if f[8] == "=input" {
            input.clone()
        } else {
            hex(f[8])
        };
        assert_eq!(bytes, want, "bytes {line}");
        assert_eq!(bytes.len().to_string(), f[7], "len {line}");
        assert_eq!(cap.to_string(), f[6], "cap {line}");
        assert_eq!(events, target, "calls {line}");
        if f[2] == "two-pass" {
            assert_eq!(
                encode_size(&value, standard()).unwrap(),
                bytes.len() as u64,
                "{line}"
            );
        }
        let rewritten = if f[8] == "=input" {
            "same"
        } else {
            "normalized"
        };
        let kind = f[1].split('(').next().unwrap();
        *seen
            .entry(format!("{}:{kind}:{rewritten}", f[2]))
            .or_default() += 1;
    }
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(" "), COUNTS);
}

const COUNTS: &str = "grow:fixed:same=2 grow:kind1:same=4 grow:maps:normalized=7 grow:maps:same=4 \
grow:noncanonical:normalized=5 grow:refused=3 grow:rotated:normalized=6 grow:rotated:same=2 \
grow:signatures:same=7 grow:unit:same=4 two-pass:fixed:same=2 two-pass:kind1:same=4 \
two-pass:maps:normalized=7 two-pass:maps:same=4 two-pass:noncanonical:normalized=5 two-pass:refused=2 \
two-pass:rotated:normalized=6 two-pass:rotated:same=2 two-pass:signatures:same=7 two-pass:unit:same=4";
