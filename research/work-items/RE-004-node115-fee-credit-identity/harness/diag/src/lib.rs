// SPDX-License-Identifier: MIT
// Stand-in for the cross-crate report hook reached through GOT 0x64e4ea8.
#[inline(never)]
#[track_caller]
pub fn report(code: u64) {
    std::hint::black_box((code, core::panic::Location::caller()));
}
