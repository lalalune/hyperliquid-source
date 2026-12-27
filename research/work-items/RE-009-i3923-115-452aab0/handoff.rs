//! Ownership projection only. Queue internals and validation are opaque.
use std::sync::atomic::{AtomicPtr, Ordering};

extern "C-unwind" {
    fn overflow();
    fn remote();
    fn missing_parker() -> !;
    fn release(core: *mut u8);
    fn spawn();
}

struct Owned(*mut u8);

impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { release(self.0) }
    }
}

// The selector encodes a path through the wrapper, not its calling convention.
// Safety: incoming and any displaced pointer are distinct owned cores.
// The external calls must obey the abstract ownership contract above.
#[no_mangle]
pub unsafe fn handoff(slot: &AtomicPtr<u8>, incoming: *mut u8, path: u8) {
    let core = Owned(incoming);
    match path {
        0 => overflow(),
        1 => remote(),
        2 => missing_parker(),
        _ => {}
    }
    let old = slot.swap(core.0, Ordering::SeqCst);
    std::mem::forget(core);
    if !old.is_null() {
        drop(Owned(old));
    }
    spawn();
}
