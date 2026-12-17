#[path = "../src/thread_name.rs"]
mod owned;

use node115_owned_cstring::{Error, convert};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Trace {
    calls: usize,
    old: usize,
    new: usize,
    refuse: bool,
}

thread_local! {
    static ACTIVE: Cell<Option<Trace>> = const { Cell::new(None) };
}

fn record(old: usize, new: usize) -> bool {
    ACTIVE
        .try_with(|slot| {
            let Some(mut t) = slot.get() else {
                return false;
            };
            t.calls += 1;
            t.old = old;
            t.new = new;
            slot.set(Some(t));
            t.refuse
        })
        .unwrap_or(false)
}

struct Observer;
#[global_allocator]
static ALLOC: Observer = Observer;

// SAFETY: the observer never allocates. Forward unchanged layouts and pointers
// to System, leaving the original allocation intact on a refused realloc.
unsafe impl GlobalAlloc for Observer {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if record(0, layout.size()) {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if record(layout.size(), size) {
            return std::ptr::null_mut();
        }
        unsafe { System.realloc(ptr, layout, size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn check(input: &str, spare: usize, refuse: bool) {
    let n = input.len();
    let cap = n + spare;
    let mut name = String::with_capacity(cap);
    name.push_str(input);
    assert_eq!(name.capacity(), cap);
    let original = name.as_ptr();
    ACTIVE.set(Some(Trace {
        refuse,
        ..Trace::default()
    }));
    let result = owned::thread_name(name);
    let trace = ACTIVE.take().unwrap();

    // 5ca585e bypasses finalization. 141e189 grows a full buffer,
    // 141e199 skips shrink exactly when cap == n + 1 for valid spares.
    let nul = input.find('\0');
    let expected = if nul.is_some() || spare == 1 {
        Trace::default()
    } else {
        Trace {
            calls: 1,
            old: cap,
            new: n + 1,
            refuse,
        }
    };
    assert_eq!(trace, expected, "len={n} spare={spare}");
    if refuse {
        assert_eq!(result, Err(Error::Allocation));
    } else if let Some(position) = nul {
        let Err(Error::InteriorNul {
            position: at,
            bytes,
        }) = result
        else {
            panic!()
        };
        assert_eq!(at, position);
        assert_eq!(bytes.as_ptr(), original);
        assert_eq!(bytes.capacity(), cap);
        assert_eq!(bytes, input.as_bytes());
    } else {
        let bytes = result.unwrap();
        if spare == 1 {
            assert_eq!(bytes.as_ptr(), original);
        }
        assert_eq!(&*bytes, convert(input.as_bytes()).unwrap());
        assert_eq!(&bytes[..n], input.as_bytes());
        assert_eq!(&bytes[n..], &[0]);
    }
}

#[test]
fn owned_capacity_and_rejection() {
    for n in [0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 255] {
        let input = "x".repeat(n);
        for spare in [0, 1, 2, 64] {
            check(&input, spare, false);
            for at in 0..n {
                let mut bad = input.clone();
                bad.replace_range(at..=at, "\0");
                bad.push('\0');
                check(&bad, spare, false);
            }
        }
        check(&input, 0, true);
    }
    check("é🦀", 0, false);
    check("é🦀\0", 0, false);
}
