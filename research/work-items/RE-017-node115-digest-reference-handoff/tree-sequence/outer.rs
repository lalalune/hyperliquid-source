// Offline Rust probe. Forward every allocation to System, recording only sizes.
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

struct Recorder;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static SIZES: [AtomicUsize; 2048] = [const { AtomicUsize::new(0) }; 2048];

unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ACTIVE.load(Relaxed) {
            if let Some(slot) = SIZES.get(COUNT.fetch_add(1, Relaxed)) {
                slot.store(layout.size(), Relaxed);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Recorder = Recorder;

use std::collections::VecDeque;

fn main() {
    for n in (1..=90).chain([137, 578, 628, 629, 630]) {
        let mut map = BTreeMap::new();
        for i in 0..n {
            map.insert(
                [i as u64; 4],
                (
                    VecDeque::<[u64; 13]>::with_capacity(i + 1),
                    VecDeque::<[u64; 12]>::with_capacity(n - i),
                ),
            );
        }
        let iter = std::hint::black_box(map.into_iter());
        COUNT.store(0, Relaxed);
        ACTIVE.store(true, Relaxed);
        drop(iter);
        ACTIVE.store(false, Relaxed);
        print!("{n}");
        for slot in &SIZES[..COUNT.load(Relaxed)] {
            print!(" {}", slot.load(Relaxed));
        }
        println!();
    }
}
