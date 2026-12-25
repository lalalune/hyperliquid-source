// MIT. Single-threaded probe. No allocation or formatting in the recorder.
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
static SIZES: [AtomicUsize; 16] = [const { AtomicUsize::new(0) }; 16];
static MARKER: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ACTIVE.load(SeqCst) {
            if ptr as usize == MARKER.load(SeqCst) {
                COUNT.store(0, SeqCst);
                MARKER.store(0, SeqCst);
            } else if let Some(slot) = SIZES.get(COUNT.fetch_add(1, SeqCst)) {
                slot.store(layout.size(), SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn main() {
    for n in [0, 1, 2, 11, 12, 13, 77, 78, 88, 89, 100, 512, 1024, 4096] {
        for reverse in [false, true] {
            let mut map = BTreeMap::new();
            for i in 0..n {
                let key = if reverse { n - 1 - i } else { i };
                let mut fields = PayloadFields::default();
                if key == n - 1 {
                    fields.words.push(1);
                    MARKER.store(fields.words.as_ptr() as usize, SeqCst);
                }
                map.insert(key, Payload::Shifted(fields));
            }
            if n == 0 && reverse {
                map.insert(0, Payload::Inline(Default::default(), 0));
                map.remove(&0).unwrap();
            }
            let tree = Additional::Tree(map);
            COUNT.store(0, SeqCst);
            ACTIVE.store(true, SeqCst);
            drop(std::hint::black_box(tree));
            ACTIVE.store(false, SeqCst);
            assert_eq!(MARKER.load(SeqCst), 0);
            print!("{n} {reverse}");
            for size in &SIZES[..COUNT.load(SeqCst)] {
                print!(" {}", size.load(SeqCst));
            }
            println!();
        }
    }
}
