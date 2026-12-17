//! #115 account header to the nine input words at 0x2b921f4.
//! Addresses are numeric only. No memory is read through these words.
pub fn initialize([capacity, base, start, len]: [u64; 4]) -> [u64; 9] {
    if capacity == 1 << 63 {
        let tag = u64::from(base != 0);
        let remaining = if base == 0 { 0 } else { len };
        return [tag, 0, base, start, tag, 0, base, start, remaining];
    }
    // A single subtraction even for malformed heads. Empty spans both
    // start at base, regardless of the stored head.
    let head = if len == 0 {
        0
    } else if start >= capacity {
        start - capacity
    } else {
        start
    };
    let room = capacity.wrapping_sub(head);
    let first = len.min(room);
    let tail = len - first;
    let address = |i: u64| base.wrapping_add(i.wrapping_mul(72));
    let end = if tail == 0 {
        head.wrapping_add(first)
    } else {
        capacity
    };
    [
        2,
        address(head),
        address(end),
        base,
        address(tail),
        0,
        address(end),
        base,
        tail,
    ]
}
