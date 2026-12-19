#[no_mangle]
#[inline(never)]
#[track_caller]
pub fn overflow_event(code: u8) {
    let l = std::panic::Location::caller();
    std::hint::black_box((code, l.line()));
}
