//! The test binary alone can fail one realloc on a specific Vec. The
//! writer still runs its real try_reserve and maps the resulting error.
use super::*;
use rmp::encode::ValueWriteError;
use rmp_serde::encode::{Error, FallibleWriter};
use std::alloc::{GlobalAlloc, Layout};
use std::ptr;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering::SeqCst};
use tikv_jemallocator::Jemalloc;

struct FailOnce;
#[global_allocator]
static ALLOC: FailOnce = FailOnce;
static GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());
static WATCHED: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
static REQUESTED: AtomicUsize = AtomicUsize::new(0);

// SAFETY: All successful allocations and frees use the same allocator.
// For the watched pointer only, a null realloc result leaves the original
// allocation valid. No allocation, formatting or unwinding in the hook.
unsafe impl GlobalAlloc for FailOnce {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Pass the caller's valid nonzero layout through unchanged.
        unsafe { Jemalloc.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: All live pointers and their layouts came from Jemalloc.
        unsafe { Jemalloc.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, p: *mut u8, old: Layout, size: usize) -> *mut u8 {
        if WATCHED
            .compare_exchange(p, ptr::null_mut(), SeqCst, SeqCst)
            .is_ok()
        {
            REQUESTED.store(size, SeqCst);
            return ptr::null_mut();
        }
        // SAFETY: Forward the pointer, valid layout and requested size.
        unsafe { Jemalloc.realloc(p, old, size) }
    }
}

fn write(row: &Ust, out: &mut FallibleWriter, named: bool) -> Result<(), Error> {
    if named {
        rmp_serde::encode::write_named(out, row)
    } else {
        rmp_serde::encode::write(out, row)
    }
}

#[test]
fn full_at_true_marker() {
    let _guard = GUARD.lock().unwrap();
    // At 0x421f67d equality sends the append to 0x421f7d7. The new
    // capacity is max(8, 2 * old). The other two instances agree.
    for named in [false, true] {
        let header: &[u8] = if named { b"\x81\xa1f" } else { b"\x91" };
        let row = Ust {
            f: true,
            ..Default::default()
        };
        for prefix in [0, 1, 2, 3, 4, 5, 8, 16, 37] {
            let old = prefix + header.len();
            let mut expected = vec![0xff; prefix];
            expected.extend_from_slice(header);
            let mut out = FallibleWriter(Vec::with_capacity(old));
            out.0.resize(prefix, 0xff);
            let data = out.0.as_mut_ptr();
            REQUESTED.store(0, SeqCst);
            WATCHED.store(data, SeqCst);
            let result = write(&row, &mut out, named);
            WATCHED.store(ptr::null_mut(), SeqCst);
            let Error::InvalidValueWrite(ValueWriteError::InvalidMarkerWrite(e)) =
                result.unwrap_err()
            else {
                panic!("expected a marker-write error");
            };
            assert_eq!(e.kind(), std::io::ErrorKind::OutOfMemory);
            assert_eq!(REQUESTED.load(SeqCst), (old * 2).max(8));
            assert_eq!(out.0.as_mut_ptr(), data);
            assert_eq!(out.0.capacity(), old);
            assert_eq!(out.0, expected);

            // Retry with a clean prefix and the exact same capacity.
            out.0.truncate(prefix);
            write(&row, &mut out, named).unwrap();
            expected.push(0xc3);
            assert_eq!(out.0, expected);
            assert_eq!(out.0.capacity(), (old * 2).max(8));

            // One spare byte reaches the no-growth path.
            let mut full = FallibleWriter(Vec::with_capacity(old + 1));
            full.0.resize(prefix, 0xff);
            write(&row, &mut full, named).unwrap();
            assert_eq!(full.0, expected);
            assert_eq!(full.0.capacity(), old + 1);
        }
    }
}

#[test]
fn failure_stops_before_later_fields() {
    let _guard = GUARD.lock().unwrap();
    let row = Ust {
        f: true,
        r: 2,
        a: Abstraction::P,
        s: Some(Flag::S),
        ..Default::default()
    };
    // Keep "r", "a" and "s" pending when the f key cannot fit.
    let mut out = FallibleWriter(Vec::with_capacity(2));
    WATCHED.store(out.0.as_mut_ptr(), SeqCst);
    let result = write(&row, &mut out, true);
    WATCHED.store(ptr::null_mut(), SeqCst);
    let Error::InvalidValueWrite(ValueWriteError::InvalidDataWrite(e)) = result.unwrap_err() else {
        panic!("expected a key-data error");
    };
    assert_eq!(e.kind(), std::io::ErrorKind::OutOfMemory);
    assert_eq!(out.0, b"\x84\xa1");

    // A full key, then the true marker fails instead.
    let mut out = FallibleWriter(Vec::with_capacity(3));
    WATCHED.store(out.0.as_mut_ptr(), SeqCst);
    let result = write(&row, &mut out, true);
    WATCHED.store(ptr::null_mut(), SeqCst);
    assert!(matches!(
        result,
        Err(Error::InvalidValueWrite(
            ValueWriteError::InvalidMarkerWrite(_)
        ))
    ));
    assert_eq!(out.0, b"\x84\xa1f");
    assert_eq!(
        rmp_serde::to_vec_named(&row).unwrap(),
        b"\x84\xa1f\xc3\xa1r\x02\xa1a\xa1p\xa1s\xa1s"
    );
}
