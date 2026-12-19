//! Varint writers with a byte-order argument against rows interpreted from node #115.
//!
//! Rows come from research/work-items/RE-005-i3907-ordered-varint-emulation/verify.py, which runs
//! 0x2935e30 (u64) and 0x2935c50 (u32) with the growth helpers 0x231e050 and 0x231dc90 in
//! tools/x86_115.py, with the byte-order register set to 0 and to 1. Each row fixes bytes, length,
//! capacity and every allocation request, including rows where the n-th request is refused. Order 0 is
//! replayed with `standard()`, order 1 with `standard().with_big_endian()`. This file has one test, so
//! the allocator sees only its requests.
//!
//! Where #115 calls the allocation-error handler 0x141e264, bincode-fork returns an error; the vector
//! left behind must still be the target's.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bincode_fork::{EncodeError, EncoderImpl, VecWriter, Writer, standard};

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-ordered-varint-emulation/vectors.tsv");

struct Counting;

static RECORD: AtomicBool = AtomicBool::new(false);
static REFUSE: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static SIZES: [AtomicUsize; 16] = [const { AtomicUsize::new(0) }; 16];

/// Record a request; true when this request is the one to refuse.
fn note(size: usize) -> bool {
    if !RECORD.load(Ordering::SeqCst) {
        return false;
    }
    let at = COUNT.fetch_add(1, Ordering::SeqCst);
    SIZES[at].store(size, Ordering::SeqCst);
    at + 1 == REFUSE.load(Ordering::SeqCst)
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if note(layout.size()) {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if note(new_size) {
            return std::ptr::null_mut();
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn row(f: &[&str]) {
    let value: u64 = f[1].parse().unwrap();
    let config = match f[2] {
        "0" => standard(),
        "1" => standard().with_big_endian(),
        other => panic!("unknown byte order {other}"),
    };
    let prefill: usize = f[3].parse().unwrap();
    let free: usize = f[4].parse().unwrap();
    let refuse: usize = f[5].parse().unwrap();
    let mut writer = VecWriter::with_capacity(prefill + free);
    let fill: Vec<u8> = (0..prefill).map(|i| 0xA0 + i as u8).collect();
    writer.write(&fill).unwrap();
    let mut enc = EncoderImpl::new(writer, config);

    COUNT.store(0, Ordering::SeqCst);
    REFUSE.store(refuse, Ordering::SeqCst);
    RECORD.store(true, Ordering::SeqCst);
    let got = match f[0] {
        "u64" => enc.write_u64(value),
        "u32" => enc.write_u32(u32::try_from(value).unwrap()),
        other => panic!("unknown row kind {other}"),
    };
    RECORD.store(false, Ordering::SeqCst);

    match f[6] {
        "ok" => assert!(got.is_ok(), "{f:?}"),
        // #115 reaches 0x141e264(1, size) and does not return; bincode-fork reports it.
        "refused" => assert!(
            matches!(got, Err(EncodeError::Other("allocation failed"))),
            "{f:?}"
        ),
        other => panic!("unexpected outcome {other}"),
    }
    let requests: Vec<String> = (0..COUNT.load(Ordering::SeqCst))
        .map(|i| SIZES[i].load(Ordering::SeqCst).to_string())
        .collect();
    let out = enc.into_writer().into_inner();
    let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(if hex.is_empty() { "-" } else { &hex }, f[9], "bytes {f:?}");
    assert_eq!(out.len().to_string(), f[8], "length {f:?}");
    assert_eq!(out.capacity().to_string(), f[7], "capacity {f:?}");
    let joined = requests.join(",");
    assert_eq!(
        if joined.is_empty() { "-" } else { &joined },
        f[10],
        "allocations {f:?}"
    );
}

#[test]
fn ordered_varint_writers_match_node115_in_both_byte_orders() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "fn\tvalue\torder\tprefill\tfree\trefuse\toutcome\tcap\tlen\tbytes\trequests"
    );
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 11, "{line}");
        row(&f);
        *seen
            .entry(format!("{}/{}:{}", f[0], f[2], f[6]))
            .or_default() += 1;
    }
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(
        counts.join(" "),
        "u32/0:ok=220 u32/0:refused=60 u32/1:ok=220 u32/1:refused=60 \
         u64/0:ok=286 u64/0:refused=120 u64/1:ok=286 u64/1:refused=120"
    );
}
