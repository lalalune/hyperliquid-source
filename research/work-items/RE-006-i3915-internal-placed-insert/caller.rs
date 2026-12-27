// SPDX-License-Identifier: MIT
// Appended after the upstream type definitions and private wrapper.
// This entry keeps a direct call while leaving its inputs opaque.
#[unsafe(no_mangle)]
pub fn invoke(s: Placed, a: u64, c: u64, d: u64) {
    black_box(wrapper(s, a, c, d));
}

fn main() {
    black_box(invoke as *const ());
    black_box(inner as *const ());
}
