/// Overflow event hook (stand-in for the node qtys overflow reporter).
#[track_caller]
#[inline(never)]
pub fn overflow(op: u8) {
    let l = core::panic::Location::caller();
    std::hint::black_box((op, l));
}
