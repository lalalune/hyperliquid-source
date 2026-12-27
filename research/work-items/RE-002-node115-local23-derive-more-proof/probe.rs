// Native, single-threaded observation of the vendored encoder only.
use alloy_primitives::Bytes;
use alloy_sol_types::{SolValue, Word};
use std::alloc::{GlobalAlloc, Layout, System};
use std::ops::IndexMut;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Trace;
#[global_allocator]
static ALLOCATOR: Trace = Trace;
static STEP: AtomicUsize = AtomicUsize::new(0);
static FIRST: AtomicUsize = AtomicUsize::new(0);
static SECOND: AtomicUsize = AtomicUsize::new(0);

// Forward every layout and pointer unchanged. No allocation or panic in hooks.
unsafe impl GlobalAlloc for Trace {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        match (STEP.load(Relaxed), layout.size(), layout.align()) {
            (0, _, _) => {}
            (1, 32, 1) => {
                FIRST.store(ptr as usize, Relaxed);
                STEP.store(2, Relaxed);
            }
            (2, 32, 8) => {
                SECOND.store(ptr as usize, Relaxed);
                STEP.store(3, Relaxed);
            }
            _ => STEP.store(99, Relaxed),
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        match (STEP.load(Relaxed), layout.size(), layout.align()) {
            (0, _, _) => {}
            (3, 32, 8) if ptr as usize == SECOND.load(Relaxed) => STEP.store(4, Relaxed),
            _ => STEP.store(99, Relaxed),
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn main() {
    for n in [0, u64::MAX, 0x0102030405060708]
        .into_iter()
        .chain((0..64).map(|i| 1u64 << i))
    {
        let mut word = Word::ZERO;
        let base = word.as_ptr();
        let tail = IndexMut::index_mut(&mut word, 24..);
        assert_eq!(tail.as_ptr(), base.wrapping_add(24));
        tail.copy_from_slice(&n.to_be_bytes());

        STEP.store(1, Relaxed);
        let bytes: Bytes = n.abi_encode().into();
        assert_eq!(STEP.swap(0, Relaxed), 4);
        assert_eq!(bytes.as_ptr() as usize, FIRST.load(Relaxed));
        assert_eq!(bytes.as_ref(), &word.0);
        for byte in bytes.iter() {
            print!("{byte:02x}");
        }
        println!();
    }
}
