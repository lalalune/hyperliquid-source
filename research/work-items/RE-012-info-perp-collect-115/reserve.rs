
// SPDX-License-Identifier: MIT
// Keep the allocation helper shared with a second, differently aligned
// element layout. This is a compilation control outside the query.
#[cfg(shared)]
#[no_mangle]
pub fn reserve_bytes(bytes: &mut Vec<u8>, additional: usize) {
    bytes.reserve(additional);
}
