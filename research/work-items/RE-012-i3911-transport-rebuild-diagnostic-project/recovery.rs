// SPDX-License-Identifier: MIT
// Independently authored from node #115 instruction/data observations.
// Opaque type discriminator: no claim about its Rust type name or stability.
const TOKEN: [u8; 16] = [0x6d,0x5d,0xcb,0xd6,0x2c,0x50,0xeb,0x63,0x78,0x41,0xa6,0x57,0x71,0x1b,0x8b,0xb9];
#[no_mangle]
pub unsafe extern "C" fn diagnostic_project(object: usize, token: *const [u8;16]) -> usize {
    if token.read_unaligned() == TOKEN { object.wrapping_add(0x38) } else { 0 }
}
