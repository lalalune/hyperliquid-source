// Clean-room overflow-event hook for RE-007 #3920 (0x2703230).
#[track_caller]
#[inline(never)]
pub fn overflow(op: u8) {
    let l = core::panic::Location::caller();
    std::hint::black_box((op, l));
}
