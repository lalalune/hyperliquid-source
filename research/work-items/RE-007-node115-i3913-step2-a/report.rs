// SPDX-License-Identifier: MIT
//! Test sink for the external reporting boundary. Distinguish the two
//! operations by the source location. Both pass zero in the first argument.
#[inline(never)]
#[track_caller]
pub fn report(code: u64) {
    eprintln!("report {code} {}", std::panic::Location::caller().line());
}
