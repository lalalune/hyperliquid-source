//! Single-threaded observation of independent Rust only.
#[path = "../../../../src/action-dispatch/src/accounts/cancellation_inputs.rs"]
mod inputs;
use inputs::{Additional, Payload, PayloadFields};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

struct Recorder;
#[global_allocator]
static ALLOC: Recorder = Recorder;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static SIZES: [AtomicUsize; 16] = [const { AtomicUsize::new(0) }; 16];

// Forward unchanged to System. Do not allocate, print or panic inside hooks.
unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        if ACTIVE.load(SeqCst) {
            if let Some(slot) = SIZES.get(COUNT.fetch_add(1, SeqCst)) {
                slot.store(layout.size(), SeqCst);
            }
        }
        unsafe { System.dealloc(p, layout) }
    }
}

fn row(n: u64) -> (u64, Payload) {
    let fields = PayloadFields {
        leading: (n == 1).then_some(99),
        words: Vec::with_capacity(n as usize),
        blocks: match n {
            0 => None,
            1 => Some(Vec::new()),
            _ => Some(Vec::with_capacity(n as usize)),
        },
        ..Default::default()
    };
    let v = if n % 2 == 0 {
        Payload::Inline(fields, 0)
    } else {
        Payload::Shifted(fields)
    };
    (n, v)
}

fn check(v: Additional, expected: &[usize]) {
    COUNT.store(0, SeqCst);
    ACTIVE.store(true, SeqCst);
    drop(v);
    ACTIVE.store(false, SeqCst);
    let sizes: Vec<_> = SIZES[..COUNT.load(SeqCst)]
        .iter()
        .map(|s| s.load(SeqCst))
        .collect();
    println!("deallocation bytes {sizes:?}");
    assert_eq!(sizes, expected);
}

fn main() {
    assert_eq!(size_of::<Payload>(), 216);
    assert_eq!(size_of::<(u64, Payload)>(), 224);
    for n in 0..4 {
        let r = row(n);
        let fields = match &r.1 {
            Payload::Inline(f, _) | Payload::Shifted(f) => f,
        };
        let base = std::ptr::addr_of!(r) as usize;
        let words = std::ptr::addr_of!(fields.words) as usize - base;
        let blocks = std::ptr::addr_of!(fields.blocks) as usize - base;
        println!("row {n} offsets {words} {blocks}");
        let shift = (n as usize % 2) * 8;
        assert_eq!((words, blocks), (56 + shift, 96 + shift));
    }
    let mut ring = VecDeque::with_capacity(4);
    ring.extend([row(0), row(0), row(0), row(1)]);
    ring.pop_front();
    ring.pop_front();
    ring.extend([row(2), row(3)]);
    assert_eq!(ring.as_slices().1.len(), 2);
    check(Additional::Deque(ring), &[8, 16, 64, 24, 96, 896]);
    check(
        Additional::Tree((0..4).rev().map(row).collect()),
        &[8, 16, 64, 24, 96, 2480],
    );
    check(Additional::Deque(VecDeque::new()), &[]);
    check(Additional::Tree(Default::default()), &[]);
}
