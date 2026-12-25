// MIT. Single-threaded synthetic fixtures. Never dereference private node fields.
#[path = "../../../../src/action-dispatch/src/accounts/cancellation_inputs.rs"]
mod inputs;
use inputs::{Additional, Payload, PayloadFields};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

struct Recorder;
#[global_allocator]
static GLOBAL: Recorder = Recorder;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static EVENTS: [(AtomicUsize, AtomicUsize); 4096] =
    [const { (AtomicUsize::new(0), AtomicUsize::new(0)) }; 4096];

unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ACTIVE.load(SeqCst) {
            if let Some((addr, bytes)) = EVENTS.get(COUNT.fetch_add(1, SeqCst)) {
                addr.store(ptr as usize, SeqCst);
                bytes.store(layout.size(), SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn observe(n: u64, reverse: bool) {
    let mut tree = BTreeMap::new();
    for i in 0..n {
        let key = if reverse { n - i - 1 } else { i };
        let fields = PayloadFields {
            words: vec![key],
            ..Default::default()
        };
        tree.insert(
            key,
            if key % 2 == 0 {
                Payload::Shifted(fields)
            } else {
                Payload::Inline(fields, 0)
            },
        );
    }
    let mut labels = BTreeMap::new();
    let mut nodes = BTreeMap::new();
    print!("{n} {reverse}");
    for (k, v) in &tree {
        let fields = match v {
            Payload::Shifted(f) | Payload::Inline(f, _) => f,
        };
        let key = k as *const u64 as usize;
        let value = v as *const Payload as usize;
        let index = (value - key - 88) / 208;
        assert!(index < 11);
        let node = value - 96 - 216 * index;
        assert_eq!(key, node + 8 + 8 * index);
        let id = *nodes.entry(node).or_insert(*k);
        if index == 0 {
            assert!(labels.insert(node, ('n', id)).is_none());
        }
        assert!(
            labels
                .insert(fields.words.as_ptr() as usize, ('k', *k))
                .is_none()
        );
        print!(" {id}.{index}");
    }
    println!();
    let owned = Additional::Tree(tree);
    COUNT.store(0, SeqCst);
    ACTIVE.store(true, SeqCst);
    drop(std::hint::black_box(owned));
    ACTIVE.store(false, SeqCst);
    let count = COUNT.load(SeqCst);
    assert_eq!(count, labels.len());
    for (addr, size) in &EVENTS[..count] {
        let (kind, id) = labels.remove(&addr.load(SeqCst)).unwrap();
        print!("{kind}{id}/{} ", size.load(SeqCst));
    }
    println!();
}

fn main() {
    for n in [1, 11, 24, 70, 180, 480, 1400] {
        for reverse in [false, true] {
            observe(n, reverse);
        }
    }
}
