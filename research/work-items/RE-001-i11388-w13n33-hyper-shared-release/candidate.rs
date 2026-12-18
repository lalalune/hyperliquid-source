// SPDX-License-Identifier: MIT
// Independently authored from node #115 instruction and memory-access evidence.
use std::sync::atomic::{AtomicUsize, Ordering, fence};
#[repr(C)]
pub struct Shared {
    strong: usize,
    weak: AtomicUsize,
    opaque: [u8; 32],
    present: usize,
    payload: [u8; 104],
}
unsafe extern "C" { fn release_allocation(p: *mut Shared, size: usize, alignment_log: usize); }
unsafe extern "C-unwind" { fn payload_boundary(p: *mut u8); }
#[inline(never)]
unsafe fn drop_payload(p: *mut u8) { unsafe { payload_boundary(p) } }
struct WeakGuard(*mut Shared);
impl Drop for WeakGuard {
    fn drop(&mut self) { unsafe {
        let p = self.0;
        if p as usize != usize::MAX && (*p).weak.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            release_allocation(p, 160, 0);
        }
    } }
}
// Caller must provide a live, aligned allocation, with the final strong owner
// already removed. Payload drop can unwind; weak release must happen either way.
#[no_mangle]
pub unsafe fn shared_release(slot: *const *mut Shared) { unsafe {
    let p = *slot;
    let _guard = WeakGuard(p);
    if (*p).present != 0 { drop_payload(std::ptr::addr_of_mut!((*p).payload).cast()); }
} }
