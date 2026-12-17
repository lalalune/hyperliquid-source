// SPDX-License-Identifier: MIT
// Reuse the existing registry fixtures and behavioral controls.
include!("validator_disabled_state.rs");
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Tracking;
thread_local! {
    static WATCH: Cell<(usize, usize, usize, usize)> = const { Cell::new((0, 0, 0, 0)) };
}
unsafe impl GlobalAlloc for Tracking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = System.alloc(layout);
        let _ = WATCH.try_with(|w| {
            let (size, ptr, allocations, frees) = w.get();
            if size != 0 && layout.size() == size && ptr == 0 && !p.is_null() {
                w.set((size, p as usize, allocations + 1, frees));
            }
        });
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        let _ = WATCH.try_with(|w| {
            let (size, ptr, allocations, frees) = w.get();
            if ptr != 0 && ptr == p as usize {
                // Retain the pointer, so a duplicate deallocation cannot pass.
                w.set((size, ptr, allocations, frees + if layout.size() == size { 1 } else { 100 }));
            }
        });
        System.dealloc(p, layout);
    }
}
#[global_allocator]
static ALLOCATOR: Tracking = Tracking;
fn arm(size: usize) { WATCH.with(|w| w.set((size, 0, 0, 0))); }
fn finish(expected_allocations: usize, expected_frees: usize) {
    let (_, _, allocations, frees) = WATCH.with(|w| w.replace((0, 0, 0, 0)));
    assert_eq!((allocations, frees), (expected_allocations, expected_frees));
}

#[test]
fn halt_unwind_releases_full_capacity_and_preserves_installed_state() {
    for fail_at in 0..3 {
        let mut r = registry("abc", D::UserDisabled, true, 3);
        let mut calls = [0; 3];
        let mut n = 0;
        arm(24);
        let result = catch_unwind(AssertUnwindSafe(|| {
            r.apply_validator_disabled("abc", true, |n| *n, |_, id| {
                calls[n] = id;
                n += 1;
                if n - 1 == fail_at { std::panic::panic_any(19u8); }
            }).unwrap();
        }));
        finish(1, 1);
        assert!(result.is_err());
        assert_eq!(n, fail_at + 1);
        assert_eq!(&calls[..n], &[10000, 10001, 10002][..n]);
        assert_eq!(state(&r).disabled_state, D::ValidatorDisabled);
        assert!(state(&r).m);
        assert_eq!(state(&r).n_reserve_deployments_used, 37);
    }
}

#[test]
fn arithmetic_unwind_releases_allocation_before_any_halt() {
    // Multiplication overflow before any writes; addition overflow after a valid prefix.
    let p = u64::MAX / 10000;
    let remainder = u64::MAX - p * 10000;
    for (page, count) in [(p + 1, 3), (p, remainder + 2), (p, remainder + 3)] {
        let mut r = registry("abc", D::Na, false, count);
        r.get_mut(Pdi(1)).unwrap().pdi = Pdi(page as usize);
        let mut calls = 0;
        arm((count * 8) as usize);
        let result = catch_unwind(AssertUnwindSafe(|| {
            r.apply_validator_disabled("abc", true, |n| *n, |_, _| calls += 1).unwrap();
        }));
        finish(1, 1);
        assert!(result.is_err());
        assert_eq!(calls, 0);
        assert_eq!(state(&r).disabled_state, D::ValidatorDisabled);
    }
}

#[test]
fn success_empty_and_enable_allocation_controls() {
    for (disabled, count, expected) in [(true, 3, 1), (true, 0, 0), (false, 3, 0)] {
        let mut r = registry("abc", D::ValidatorDisabled, false, count);
        let mut calls = 0;
        arm(24);
        r.apply_validator_disabled("abc", disabled, |n| *n, |_, _| calls += 1).unwrap();
        finish(expected, expected);
        assert_eq!(calls, if disabled { count } else { 0 });
    }
}
