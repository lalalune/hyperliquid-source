#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Nine consecutive words passed by address to the first helper in the
/// direct and timed work callbacks. Input is the first four words at RDI.
/// All addresses are numeric snapshots. No pointer is dereferenced here.
pub fn work_record([capacity, base, head, len]: [u64; 4]) -> [u64; 9] {
    // NEG overflows only for this exact bit pattern. This form carries
    // a presence flag and copies raw words instead of making ranges.
    if capacity == 1 << 63 {
        let present = u64::from(base != 0);
        let last = if base == 0 { 0 } else { len };
        return [present, 0, base, head, present, 0, base, head, last];
    }

    // The ring-like form normalizes the head at most once. Preserve
    // machine arithmetic even for snapshots outside normal invariants.
    let start = if len == 0 {
        0
    } else if head >= capacity {
        head - capacity
    } else {
        head
    };
    let first = len.min(capacity.wrapping_sub(start));
    let rest = len - first;
    let address = |index: u64| base.wrapping_add(index.wrapping_mul(40));
    let end = address(start.wrapping_add(first));
    [
        2,
        address(start),
        end,
        base,
        address(rest),
        0,
        end,
        base,
        rest,
    ]
}
