// SPDX-License-Identifier: MIT
// Independently authored from node #115 instructions; no upstream source copied.
unsafe extern "C" { fn release_block(pointer: u64, bytes: u64, alignment_class: u32); }
/// Raw observed layout. Caller supplies twelve readable words and valid owned
/// allocations whenever their corresponding capacity is nonzero. The external
/// release routine must not unwind or modify this state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn connector_cleanup(state: *const u64) {
    let entries = unsafe { *state.add(11) };
    if entries != 0 {
        unsafe { release_block(*state.add(9), entries.wrapping_mul(32), 0) };
    }
    let bytes = unsafe { *state };
    if bytes != 0 {
        unsafe { release_block(*state.add(1), bytes, 0) };
    }
}
