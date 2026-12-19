//! Two #115 vector decoders with their real record elements against rows interpreted from the target.
//!
//! Rows come from research/work-items/RE-005-i3907-record-vector-decode-emulation/verify.py, which runs
//! 0x232be90 with element 0x2455370 (`([u8; 20], signature)`, 96-byte slots) and 0x232d520 with element
//! 0x29356c0 (`([u8; 20], u64)`, 32-byte slots) in tools/x86_115.py. Each row fixes the result, the
//! capacity, the slice cursor, the stored budget and the allocator calls.

use bincode_fork::de::BlockSignature;
use bincode_fork::{
    Decode, DecodeError, DecoderImpl, IntegerType, MAX_PREALLOCATION_SIZE, SliceReader, standard,
};

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// Records the largest allocation made on this thread, so the vector buffer the crate requests can be
/// compared with the target's malloc size on success and on failure.
struct Largest;

thread_local! {
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = LARGEST.try_with(|c| c.set(c.get().max(layout.size())));
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Largest = Largest;

const ROWS: &str = include_str!(
    "../../../research/work-items/RE-005-i3907-record-vector-decode-emulation/vectors.tsv"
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

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn integer_type(tag: u8) -> IntegerType {
    match tag {
        2 => IntegerType::U32,
        3 => IntegerType::U64,
        4 => IntegerType::U128,
        12 => IntegerType::Reserved,
        other => panic!("integer type tag {other} not used by these rows"),
    }
}

fn error(text: &str) -> DecodeError {
    let (name, arg) = match text.split_once('(') {
        Some((name, rest)) => (name, rest.trim_end_matches(')')),
        None => (text, ""),
    };
    match name {
        "UnexpectedEnd" => DecodeError::UnexpectedEnd {
            additional: arg.parse().unwrap(),
        },
        "LimitExceeded" => DecodeError::LimitExceeded,
        "InvalidIntegerType" => {
            let (e, f) = arg.split_once(',').unwrap();
            DecodeError::InvalidIntegerType {
                expected: integer_type(e.parse().unwrap()),
                found: integer_type(f.parse().unwrap()),
            }
        }
        other => panic!("unexpected error text {other}"),
    }
}

fn signature_text(s: &BlockSignature) -> String {
    let limbs: Vec<String> = s.limbs.iter().map(u64::to_string).collect();
    format!("{}/{}", limbs.join(","), s.recovery)
}

fn join(items: Vec<String>) -> String {
    if items.is_empty() {
        "-".into()
    } else {
        items.join(";")
    }
}

/// Decodes the row's vector; returns (items, capacity) and the Rust slot size.
fn decode(
    kind: &str,
    d: &mut DecoderImpl<SliceReader<'static>>,
) -> (Result<(String, usize), DecodeError>, usize) {
    match kind.trim_end_matches("_refuse") {
        "vec_addr_sig" => (
            Vec::<([u8; 20], BlockSignature)>::decode(d).map(|v| {
                let items = v
                    .iter()
                    .map(|(a, s)| format!("{}:{}", hex_of(a), signature_text(s)))
                    .collect();
                (join(items), v.capacity())
            }),
            size_of::<([u8; 20], BlockSignature)>(),
        ),
        "vec_addr_u64" => (
            Vec::<([u8; 20], u64)>::decode(d).map(|v| {
                let items = v
                    .iter()
                    .map(|(a, n)| format!("{}:{n}", hex_of(a)))
                    .collect();
                (join(items), v.capacity())
            }),
            size_of::<([u8; 20], u64)>(),
        ),
        other => panic!("unknown row kind {other}"),
    }
}

/// The length prefix as the target read it, when the row got past it.
fn length(input: &[u8]) -> Option<u64> {
    let mut d = DecoderImpl::new(SliceReader::new(input), standard());
    u64::decode(&mut d).ok()
}

#[test]
fn record_vectors_match_node115_result_cursor_budget_and_allocation() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "kind\tinput\tlimit\tstart_read\tstatus\toutput\tcapacity\tconsumed\tbytes_read\tcalls"
    );
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 10, "{line}");
        let input: &'static [u8] = Box::leak(hex(f[1]).into_boxed_slice());
        let config = match f[2] {
            "-" => standard(),
            limit => standard().with_limit_bytes(limit.parse().unwrap()),
        };
        let start: u64 = f[3].parse().unwrap();
        let calls = f[9];
        // The target preallocates min(len, MAX_PREALLOCATION_SIZE / slot) slots once the budget accepts
        // the length; the crate computes the same bound from the Rust element size.
        let slot = if f[0].starts_with("vec_addr_sig") {
            96
        } else {
            32
        };
        let expected_malloc = length(input)
            .filter(|&n| n > 0)
            .map(|n| n.min((MAX_PREALLOCATION_SIZE / slot) as u64) * slot as u64);
        if f[4] == "noreturn" {
            // Refused allocation: Rust aborts in handle_alloc_error with the same layout.
            let size = expected_malloc.unwrap();
            assert_eq!(
                calls,
                format!("malloc({size});handle_error(8,{size})"),
                "{line}"
            );
            *seen.entry(f[0].to_string()).or_default() += 1;
            continue;
        }
        let mut d = DecoderImpl::with_initial_bytes_read(SliceReader::new(input), config, start);
        LARGEST.with(|c| c.set(0));
        let (got, rust_slot) = decode(f[0], &mut d);
        let largest = LARGEST.with(|c| c.get());
        // Error rows allocate nothing but the vector buffer. Ok rows also allocate the formatted
        // output, so their buffer is checked through the capacity instead.
        if f[4] == "err" {
            let want = calls
                .strip_prefix("malloc(")
                .and_then(|rest| rest.split(')').next())
                .map_or(0, |n| n.parse().unwrap());
            assert_eq!(largest, want, "allocation {line}");
        }
        assert_eq!(rust_slot, slot, "{line}");
        match f[4] {
            "ok" => {
                let (items, cap) = got.unwrap_or_else(|e| panic!("{line}: {e:?}"));
                assert_eq!(items, f[5], "{line}");
                assert_eq!(cap.to_string(), f[6], "capacity {line}");
                let want = if cap == 0 {
                    "-".to_string()
                } else {
                    format!("malloc({})", cap * slot)
                };
                assert_eq!(calls, want, "calls {line}");
            }
            "err" => {
                assert_eq!(got.map(|_| ()), Err(error(f[5])), "{line}");
                if calls != "-" {
                    let size = expected_malloc.unwrap();
                    assert_eq!(
                        calls,
                        format!("malloc({size});dealloc(size={size},flags=0)"),
                        "calls {line}"
                    );
                }
            }
            other => panic!("status {other}"),
        }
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
    assert_eq!(
        counts.join(" "),
        "vec_addr_sig=187 vec_addr_sig_refuse=2 vec_addr_u64=117 vec_addr_u64_refuse=2"
    );
}
