// MIT. Run the fixture serially. Only count releases during synchronous drop.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

struct Monitor;
#[global_allocator]
static MONITOR: Monitor = Monitor;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static RELEASES: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];

// SAFETY: allocation and release always use System with the original arguments.
// Counters cannot allocate, unwind or change the lifetime of any allocation.
unsafe impl GlobalAlloc for Monitor {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ACTIVE.load(SeqCst) {
            let slot = match l.size() {
                784 => 0, // Seven slots at 0x70 each.
                0x4e0 => 1,
                0x540 => 2,
                _ => 3,
            };
            RELEASES[slot].fetch_add(1, SeqCst);
        }
        unsafe { System.dealloc(p, l) }
    }
}

fn released<T>(value: T) -> [usize; 4] {
    ACTIVE.store(true, SeqCst);
    drop(std::hint::black_box(value));
    ACTIVE.store(false, SeqCst);
    RELEASES.each_ref().map(|v| v.swap(0, SeqCst))
}

#[test]
fn live_drop_sizes() {
    type Map = L1Map<u64, Live>;
    let row = || Live([0; 4], [1; 2], false, [2; 69]);
    assert_eq!(released(Map::default()), [0; 4]);
    let mut ring = std::collections::VecDeque::with_capacity(7);
    ring.push_back((1, row()));
    assert_eq!(released(Map::Small(ring)), [1, 0, 0, 0]);
    for (n, expected) in [(0, [0; 4]), (1, [0, 1, 0, 0]), (11, [0, 1, 0, 0]), (12, [0, 2, 1, 0])] {
        for tuple in [false, true] {
            let mut tree = std::collections::BTreeMap::new();
            for i in 0..n {
                tree.insert(i, row());
            }
            let map = Map::Large(tree);
            let counts = if tuple { released(([5u8; 20], map)) } else { released(map) };
            assert_eq!(counts, expected);
        }
    }
}
