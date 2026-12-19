//! VecDeque<([u8; 20], u64)> encoding against rows interpreted from node #115 `0x5826dc0`.
//!
//! Rows come from research/work-items/RE-005-i3907-deque-encoder-emulation/verify.py. That script runs
//! 0x5826dc0, 0x5822910, 0x5963a10 and 0x5963650 in tools/x86_115.py, writing into a real byte vector.
//! Each row fixes the bytes, the final capacity and length, and every allocation request after the
//! writer was created. This file has one test, so the counting allocator sees only that test's requests.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bincode_fork::{Encode, EncoderImpl, VecWriter, standard};

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-deque-encoder-emulation/vectors.tsv");
const VALUES: [u64; 10] = [
    0,
    1,
    250,
    251,
    0xFFFF,
    0x10000,
    0xFFFF_FFFF,
    1 << 32,
    u64::MAX,
    0x0123_4567_89AB_CDEF,
];

struct Counting;

static RECORD: AtomicBool = AtomicBool::new(false);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static SIZES: [AtomicUsize; 64] = [const { AtomicUsize::new(0) }; 64];

fn note(size: usize) {
    if RECORD.load(Ordering::SeqCst) {
        let at = COUNT.fetch_add(1, Ordering::SeqCst);
        SIZES[at].store(size, Ordering::SeqCst);
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn element(i: usize) -> ([u8; 20], u64) {
    let mut addr = [0u8; 20];
    for (k, b) in addr.iter_mut().enumerate() {
        *b = (0x11 * i + k) as u8;
    }
    (addr, VALUES[i % VALUES.len()])
}

/// Build the same physical ring as the target row: capacity `cap`, first element at slot `head`.
fn ring(cap: usize, head: usize, len: usize) -> VecDeque<([u8; 20], u64)> {
    let mut deque = VecDeque::with_capacity(cap);
    assert_eq!(deque.capacity(), cap);
    for _ in 0..head {
        deque.push_back(element(99));
    }
    for _ in 0..head {
        deque.pop_front();
    }
    deque.extend((0..len).map(element));
    assert_eq!(deque.capacity(), cap);
    let (first, second) = deque.as_slices();
    let room = cap.saturating_sub(head);
    assert_eq!(
        (first.len(), second.len()),
        (len.min(room), len - len.min(room))
    );
    deque
}

#[test]
fn ring_sequence_encoder_matches_node115_bytes_capacity_and_allocations() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "deque_cap\thead\tlen\twriter_cap\trefuse\toutcome\tcap\tsize\tbytes\trequests"
    );
    let (mut checked, mut refused) = (0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 10, "{line}");
        if f[5] == "refused" {
            // Rust reports an allocation failure as an error; the target never returns. Target-only row.
            assert_ne!(f[4], "0");
            refused += 1;
            continue;
        }
        assert_eq!((f[4], f[5]), ("0", "ok"), "{line}");
        let deque_cap: usize = f[0].parse().unwrap();
        let head: usize = f[1].parse().unwrap();
        let len: usize = f[2].parse().unwrap();
        let writer_cap: usize = f[3].parse().unwrap();
        let deque = ring(deque_cap, head, len);
        let mut encoder = EncoderImpl::new(VecWriter::with_capacity(writer_cap), standard());

        COUNT.store(0, Ordering::SeqCst);
        RECORD.store(true, Ordering::SeqCst);
        deque.encode(&mut encoder).unwrap();
        RECORD.store(false, Ordering::SeqCst);

        let requests: Vec<String> = (0..COUNT.load(Ordering::SeqCst))
            .map(|i| SIZES[i].load(Ordering::SeqCst).to_string())
            .collect();
        let out = encoder.into_writer().into_inner();
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, f[8], "bytes {line}");
        assert_eq!(out.len().to_string(), f[7], "length {line}");
        assert_eq!(out.capacity().to_string(), f[6], "capacity {line}");
        let joined = requests.join(",");
        assert_eq!(
            if joined.is_empty() { "-" } else { &joined },
            f[9],
            "allocations {line}"
        );
        checked += 1;
    }
    assert_eq!((checked, refused), (984, 80));
}
