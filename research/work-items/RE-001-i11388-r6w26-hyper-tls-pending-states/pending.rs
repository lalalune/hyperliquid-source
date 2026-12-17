// SPDX-License-Identifier: MIT
// Independently authored store-only projections, not a complete TLS future.
// Caller supplies valid, disjoint output and 296-byte future storage.
#![no_std]
#[no_mangle]
pub unsafe extern "C" fn http_pending(out: *mut u64, frame: *mut u8) {
    *out = 4;
    *frame.add(0x39) = 3;
}
#[no_mangle]
pub unsafe extern "C" fn tls_pending(out: *mut u64, frame: *mut u8) {
    *frame.add(0x120) = 3;
    *out = 4;
    *frame.add(0x39) = 4;
}
