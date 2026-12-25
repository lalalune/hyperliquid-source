
#[inline(never)]
pub fn closing_tail(x: u64) -> u64 {
    std::hint::black_box(x) ^ 0x5a
}
#[used]
static CLOSING_TAIL: fn(u64) -> u64 = closing_tail;
