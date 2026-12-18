// SPDX-License-Identifier: MIT
// Independent implementation of the observed guard-release ABI.
use std::sync::atomic::{AtomicUsize, Ordering, fence};
#[repr(C)]
pub struct Guard<'a> {
    pub allocation: *const AtomicUsize,
    pub debt: Option<&'a AtomicUsize>,
}
unsafe extern "Rust" { fn release_slow(guard: &mut Guard); }
#[unsafe(no_mangle)]
pub unsafe fn release_guard(guard: &mut Guard) {
    if let Some(debt) = guard.debt.take() {
        let data = unsafe { guard.allocation.byte_add(16) } as usize;
        if debt.compare_exchange(data, 3, Ordering::SeqCst, Ordering::Relaxed).is_ok() {
            return;
        }
    }
    if unsafe { &*guard.allocation }.fetch_sub(1, Ordering::Release) == 1 {
        fence(Ordering::Acquire);
        unsafe { release_slow(guard); }
    }
}
