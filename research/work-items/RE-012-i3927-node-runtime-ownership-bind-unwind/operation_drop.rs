// SPDX-License-Identifier: MIT
// Independent model of the observed three-tag cleanup boundary.
// Opaque storage, not a claim about the original Rust type or ABI.
unsafe extern "C" {
    fn release_error(payload: *mut u8);
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn operation_drop(frame: *mut u8) {
    unsafe {
        if *frame.add(0x88) == 3
            && *frame.add(0x80) == 3
            && frame.add(0x60).cast::<u16>().read_unaligned() == 3
        {
            release_error(frame.add(0x68));
        }
    }
}
