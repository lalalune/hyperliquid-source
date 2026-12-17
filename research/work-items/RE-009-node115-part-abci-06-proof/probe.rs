// Single-threaded offline probe. Count allocation requests only during apply.
use node115_digest_reference_handoff::timer::*;
use node115_digest_vote_admission::{support::Payload, tracker::*};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counting;
static CALLS: AtomicUsize = AtomicUsize::new(0);
#[global_allocator]
static ALLOC: Counting = Counting;

// Forward each unchanged request to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        CALLS.fetch_add(1, Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn measure(weight: u64, short: u8, fraction: f64) -> usize {
    let mut history = History::new();
    let entry = history.entry(7).or_default();
    let support = entry.candidates.entry([3; 32]).or_default();
    support.long.insert([1; 32], Payload([0; 72]));
    for i in 0..short {
        support.short.insert([i; 20], Payload([i; 72]));
    }
    let mut state = PendingProducer {
        pending: PendingStorage::Tree(Default::default()),
        watermark: 0,
        match_word: 0xffff,
    };
    let ctx = RecheckContext {
        weights: &[([1; 32], weight), ([2; 32], 1)].into(),
        eligible: &Default::default(),
        stored_total: 1,
        fraction,
    };
    let selected = weight == 3 && fraction == 0.0;
    CALLS.store(0, Relaxed);
    let result = ctx.apply(&mut history, &mut state, 0, Clock(20, 1, 0), || {});
    let requests = CALLS.load(Relaxed);
    assert_eq!(result, Some(usize::from(selected)));
    assert_eq!(history[&7].selected, selected.then_some([3; 32]));
    requests
}

fn main() {
    for weight in [3, 2] {
        for fraction in [0.5, -0.0] {
            let counts = [0, 64, 65].map(|n| measure(weight, n, fraction));
            println!("weight={weight} fraction={fraction:?} short=0,64,65 requests={counts:?}");
            for count in &counts[1..] {
                if weight == 2 {
                    assert_eq!(*count, counts[0]);
                } else {
                    assert!(*count > counts[0]);
                }
            }
        }
    }
}
