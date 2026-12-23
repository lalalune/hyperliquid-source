// SPDX-License-Identifier: MIT
// A non-cross row has no mark contribution. A negative cross mark rejects the side.
#[no_mangle]
pub fn cross_mark(tag: u32, mark: &std::cell::Cell<i64>) -> Option<i64> {
    if tag != 0 {
        return Some(0);
    }
    std::hint::cold_path();
    let value = mark.get();
    if value < 0 {
        return None;
    }
    Some(value)
}
