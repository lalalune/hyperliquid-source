/// Not in #115: it only comes after the others, so that none of them has the last unwind record.
#[inline(never)]
pub fn last_in_object(x: u64) -> u64 {
    x.rotate_left(7) ^ 0x5a
}
#[used]
static KEEP: fn(u64) -> u64 = last_in_object;
