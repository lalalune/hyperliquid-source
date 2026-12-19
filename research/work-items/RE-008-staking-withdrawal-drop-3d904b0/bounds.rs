// SPDX-License-Identifier: MIT
// A single-threaded test of the independent Rust reconstruction.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Monitor;
#[global_allocator]
static ALLOC: Monitor = Monitor;
const N: usize = 132;
static ADDRESS: [AtomicUsize; N] = [const { AtomicUsize::new(0) }; N];
static RELEASE: [AtomicUsize; N] = [const { AtomicUsize::new(0) }; N];
static WATCH: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Monitor {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // No allocation, locking or unwinding during release.
        for i in 0..WATCH.load(Relaxed) {
            if ADDRESS[i].load(Relaxed) == ptr as usize {
                RELEASE[i].store(layout.size(), Relaxed);
                ADDRESS[i].store(0, Relaxed);
                break;
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}
fn borrow(_: u8, _: &CodeLine) {
    panic!("synthetic pending debit failure");
}

fn run(n: usize, tree: bool, fail: Option<usize>) -> usize {
    let mut sizes = Vec::new();
    let mut watch = |ptr: *const u8, size| {
        assert_ne!(size, 0);
        ADDRESS[sizes.len()].store(ptr as usize, Relaxed);
        RELEASE[sizes.len()].store(0, Relaxed);
        sizes.push(size);
    };
    let mut ring = std::collections::VecDeque::with_capacity(n + 3);
    // Place the first bucket near the physical end.
    let time = |i: usize| Time(std::num::NonZeroI32::new(i as i32 + 1).unwrap(), 0, 0);
    for i in 0..ring.capacity() - 1 {
        ring.push_back((time(i), Vec::new()));
    }
    while ring.pop_front().is_some() {}
    let mut pending = Pending::default();
    let mut count = 0;
    for i in 0..n {
        let mut v: Bucket = Vec::with_capacity(if i % 5 == 4 { 0 } else { 3 + i % 7 });
        if v.capacity() > 0 {
            watch(v.as_ptr().cast(), v.capacity() * 32);
            if i % 5 != 3 {
                let user = [i as u8; 20];
                pending.insert(user, (2, 2));
                for _ in 0..2 {
                    v.push(Row {
                        user,
                        amount: if Some(count) == fail { 3 } else { 1 },
                    });
                    count += 1;
                }
            }
        }
        ring.push_back((time(i), v));
    }
    let rows = if tree {
        let map: std::collections::BTreeMap<_, _> = ring.into_iter().collect();
        Buckets::Tree(map.into_iter())
    } else {
        let (a, b) = ring.as_slices();
        if n > 1 {
            assert!(!b.is_empty());
        }
        let ptr = if b.is_empty() { a.as_ptr() } else { b.as_ptr() };
        if n > 1 {
            watch(ptr.cast(), ring.capacity() * 40);
        }
        Buckets::Ring(ring.into_iter())
    };
    WATCH.store(sizes.len(), Relaxed);
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drain(rows, &mut pending)));
    WATCH.store(0, Relaxed);
    for (i, expected) in sizes.iter().enumerate() {
        assert_eq!(ADDRESS[i].load(Relaxed), 0);
        assert_eq!(RELEASE[i].load(Relaxed), *expected);
    }
    if fail.is_some() {
        assert!(result.is_err());
    } else {
        assert_eq!(result.unwrap().len(), count);
    }
    count
}

fn main() {
    assert_eq!(size_of::<Row>(), 32);
    assert_eq!(size_of::<(Time, Bucket)>(), 40);
    std::panic::set_hook(Box::new(|_| {}));
    let mut failures = 0;
    for tree in [false, true] {
        for n in [0, 1, 2, 5, 64, 65, 129] {
            for fail in 0..run(n, tree, None) {
                run(n, tree, Some(fail));
                failures += 1;
            }
        }
    }
    println!("14 complete drains and {failures} injected report unwinds checked");
}
