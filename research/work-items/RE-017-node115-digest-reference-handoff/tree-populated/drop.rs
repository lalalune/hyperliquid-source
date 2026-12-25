// Offline Rust probe. Forward every allocation to System, recording only sizes.
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

struct Recorder;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static SIZES: [AtomicUsize; 64] = [const { AtomicUsize::new(0) }; 64];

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

fn main() {
    for n in 1..=89 {
        let mut large = BTreeMap::new();
        let mut small = BTreeMap::new();
        for i in 0..n {
            large.insert([i as u64; 4], [0u64; 9]);
            small.insert([i as u32; 5], [0u32; 18]);
        }
        let pair = std::hint::black_box((large, small));
        COUNT.store(0, Relaxed);
        ACTIVE.store(true, Relaxed);
        drop(pair);
        ACTIVE.store(false, Relaxed);
        print!("{n}");
        for slot in &SIZES[..COUNT.load(Relaxed)] {
            print!(" {}", slot.load(Relaxed));
        }
        println!();
    }
}
