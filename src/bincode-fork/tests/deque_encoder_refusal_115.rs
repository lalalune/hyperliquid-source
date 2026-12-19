//! The 80 refused rows of the #115 `0x5826dc0` ring-sequence encoder, replayed with a refusing allocator.
//!
//! Rows come from research/work-items/RE-005-i3907-deque-encoder-emulation/vectors.tsv. In each refused row
//! #115 calls the allocation-error handler 0x141e264 on the n-th request and does not return; the row fixes
//! the vector it leaves behind (bytes, length, capacity) and the requests up to the refused one. Here the
//! n-th request returns null, bincode-fork returns an error, and the vector must be the target's. The
//! complete rows are checked by deque_encoder_emulation_115.rs. This file has one test, so the allocator
//! sees only that test's requests.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bincode_fork::{Encode, EncodeError, EncoderImpl, VecWriter, standard};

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
static REFUSE: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static SIZES: [AtomicUsize; 64] = [const { AtomicUsize::new(0) }; 64];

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
fn ring_sequence_encoder_refusals_leave_node115_vector_state() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "deque_cap\thead\tlen\twriter_cap\trefuse\toutcome\tcap\tsize\tbytes\trequests"
    );
    let mut checked = 0;
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 10, "{line}");
        if f[5] != "refused" {
            continue;
        }
        let deque_cap: usize = f[0].parse().unwrap();
        let head: usize = f[1].parse().unwrap();
        let len: usize = f[2].parse().unwrap();
        let writer_cap: usize = f[3].parse().unwrap();
        let refuse: usize = f[4].parse().unwrap();
        let deque = ring(deque_cap, head, len);
        let mut encoder = EncoderImpl::new(VecWriter::with_capacity(writer_cap), standard());

        COUNT.store(0, Ordering::SeqCst);
        REFUSE.store(refuse, Ordering::SeqCst);
        RECORD.store(true, Ordering::SeqCst);
        let got = deque.encode(&mut encoder);
        RECORD.store(false, Ordering::SeqCst);

        // #115 reaches 0x141e264(1, size) and does not return; bincode-fork reports it.
        assert!(
            matches!(got, Err(EncodeError::Other("allocation failed"))),
            "{line}"
        );
        let requests: Vec<String> = (0..COUNT.load(Ordering::SeqCst))
            .map(|i| SIZES[i].load(Ordering::SeqCst).to_string())
            .collect();
        let out = encoder.into_writer().into_inner();
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            if hex.is_empty() { "-" } else { &hex },
            f[8],
            "bytes {line}"
        );
        assert_eq!(out.len().to_string(), f[7], "length {line}");
        assert_eq!(out.capacity().to_string(), f[6], "capacity {line}");
        assert_eq!(requests.join(","), f[9], "allocations {line}");
        checked += 1;
    }
    assert_eq!(checked, 80);
}
