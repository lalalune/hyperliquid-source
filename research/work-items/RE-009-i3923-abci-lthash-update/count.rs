#[inline(always)]
const fn updated_bytes(previous: u64, length: u64) -> u64 {
    let (sum, overflow) = previous.overflowing_add(length);
    if overflow {
        previous.saturating_add(length)
    } else {
        sum
    }
}

const _: () = {
    let max = u64::MAX;
    assert!(updated_bytes(0, 0) == 0);
    assert!(updated_bytes(0, 1) == 1);
    assert!(updated_bytes(max - 2, 1) == max - 1);
    assert!(updated_bytes(max - 2, 2) == max);
    assert!(updated_bytes(max - 2, 3) == max);
    assert!(updated_bytes(max, 0) == max);
    assert!(updated_bytes(max, 1) == max);
};
