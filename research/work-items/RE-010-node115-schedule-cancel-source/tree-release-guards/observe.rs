// Single-threaded observation of the reconstructed Rust only.
#[path = "../../../../src/action-dispatch/src/accounts/cancellation_inputs.rs"]
mod inputs;
use inputs::{Additional, Payload, PayloadFields};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

struct Recorder;
#[global_allocator]
static GLOBAL: Recorder = Recorder;
static RECORD: AtomicBool = AtomicBool::new(false);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static RELEASES: [(AtomicUsize, AtomicUsize); 3] =
    [const { (AtomicUsize::new(0), AtomicUsize::new(0)) }; 3];

// Pass through to System without allocating or panicking in the hooks.
unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if RECORD.load(SeqCst) {
            if let Some((address, size)) = RELEASES.get(COUNT.fetch_add(1, SeqCst)) {
                address.store(ptr as usize, SeqCst);
                size.store(layout.size(), SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn observe(tag: usize, words: usize, blocks: Option<usize>) {
    let fields = PayloadFields {
        leading: (tag == 1).then_some(42),
        words: Vec::with_capacity(words),
        blocks: blocks.map(Vec::with_capacity),
        ..Default::default()
    };
    let a = fields.words.as_ptr() as usize;
    let b = fields.blocks.as_ref().map(|v| v.as_ptr() as usize);
    let value = match tag {
        2 => Payload::Shifted(fields),
        _ => Payload::Inline(fields, 0),
    };
    let tree = Additional::Tree([(7, value)].into());
    COUNT.store(0, SeqCst);
    RECORD.store(true, SeqCst);
    drop(tree);
    RECORD.store(false, SeqCst);
    print!("{tag} {words} {}", blocks.unwrap_or(1 << 63));
    let n = COUNT.load(SeqCst);
    assert_eq!(RELEASES[n - 1].1.load(SeqCst), 2480);
    for (pointer, size) in &RELEASES[..n - 1] {
        let addr = pointer.load(SeqCst);
        let field = if addr == a {
            "words"
        } else {
            assert_eq!(Some(addr), b);
            "blocks"
        };
        print!(" {field} {}", size.load(SeqCst));
    }
    println!();
}

fn main() {
    for tag in 0..3 {
        for words in [0, 1, 2, 4, 13] {
            for blocks in [None, Some(0), Some(1), Some(2), Some(9)] {
                observe(tag, words, blocks);
            }
        }
    }
}
