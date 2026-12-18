// MIT. Independent recovery of #115 queued-dispatch TLS accessor.
#![no_std]
#![feature(thread_local)]
use core::mem::MaybeUninit;
#[repr(C, align(4))]
pub struct Slot { pub opaque: [MaybeUninit<u8>; 12], pub initialized: u8, pub padding: [MaybeUninit<u8>; 3] }
extern "Rust" {
    #[thread_local]
    static mut QUEUED_TLS: Slot;
    #[cold]
    fn initialize(slot: *mut Slot, incoming: *mut u8) -> *mut Slot;
}
#[no_mangle]
pub unsafe fn queued_tls(incoming: *mut u8) -> *mut Slot {
    let slot = core::ptr::addr_of_mut!(QUEUED_TLS);
    if (*slot).initialized == 0 { initialize(slot, incoming); }
    slot
}
