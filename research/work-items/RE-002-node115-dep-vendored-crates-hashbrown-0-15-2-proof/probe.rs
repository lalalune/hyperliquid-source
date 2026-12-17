use hashbrown::{HashTable, TryReserveError};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, Ordering};

struct Reject;
static REJECT: AtomicBool = AtomicBool::new(false);
#[cfg(runtime_probe)]
#[global_allocator]
static HEAP: Reject = Reject;

// Only the single-threaded empty-table reserve runs with rejection enabled.
unsafe impl GlobalAlloc for Reject {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if REJECT.load(Ordering::SeqCst) {
            std::ptr::null_mut()
        } else {
            System.alloc(layout)
        }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[no_mangle]
pub fn probe(n: usize) -> HashTable<u64> {
    HashTable::with_capacity(n)
}

fn main() {
    for arg in std::env::args().skip(1) {
        let n = arg.parse::<usize>().unwrap();
        let mut table = HashTable::<u64>::new();
        REJECT.store(true, Ordering::SeqCst);
        let result = table.try_reserve(n, |x| *x);
        REJECT.store(false, Ordering::SeqCst);
        let (size, align) = match result {
            Ok(()) => (0, 0),
            Err(TryReserveError::CapacityOverflow) => (0, 1),
            Err(TryReserveError::AllocError { layout }) => (layout.size(), layout.align()),
        };
        let capacity = if n <= 4096 {
            let actual = probe(n);
            assert!(actual.is_empty());
            actual.capacity() as isize
        } else {
            -1
        };
        println!("{n} {size} {align} {capacity}");
    }
}
