//! Target-grounded boundary and adversarial tests for node #115
//! `node115_nonce_ring_is_ordered` (foundation `#3906`).

use node115_nonce_ring::node115_nonce_ring_is_ordered;

fn check(storage: &[u64], head: usize, count: usize) -> bool {
    // SAFETY: `storage` is a valid aligned slice of length `capacity`, and
    // callers maintain `count <= capacity` and `head < capacity` (or both 0).
    unsafe { node115_nonce_ring_is_ordered(storage.as_ptr(), storage.len(), head, count) }
}

#[test]
fn empty_and_singleton_rings_are_vacuously_ordered() {
    assert!(check(&[], 0, 0));
    assert!(check(&[42], 0, 0));
    assert!(check(&[42], 0, 1));
    assert!(check(&[u64::MAX, 0], 1, 1));
}

#[test]
fn contiguous_strictly_increasing_and_equal_adjacent_rejected() {
    assert!(check(&[1, 2, 3, 4], 0, 4));
    assert!(check(&[0, 1, u64::MAX - 1, u64::MAX], 0, 4));
    assert!(!check(&[1, 2, 2, 4], 0, 4));
    assert!(!check(&[5, 4, 3], 0, 3));
    assert!(!check(&[1, 3, 2], 0, 3));
}

#[test]
fn wraparound_head_order_and_unused_tail_ignored() {
    // Logical ring starting at head=3: [10, 20, 30, 40], unused slot 2 has 999.
    let buf = [20, 30, 40, 10];
    assert!(check(&buf, 3, 4));

    // Unused slot at index 1 holds a small value, but count=3 from head=2 reads [100, 200, 300].
    let partial = [300, 1, 100, 200];
    assert!(check(&partial, 2, 3));

    // Wraparound violation right across the capacity -> 0 boundary.
    let wrap_bad = [50, 60, 10, 50];
    assert!(!check(&wrap_bad, 2, 4));
    let wrap_desc = [49, 60, 10, 50];
    assert!(!check(&wrap_desc, 2, 4));
}

#[test]
fn unaligned_storage_pointer_reads_safely() {
    let mut raw = [0u8; 32];
    for (i, val) in [10u64, 20, 30].into_iter().enumerate() {
        raw[1 + i * 8..1 + (i + 1) * 8].copy_from_slice(&val.to_le_bytes());
    }
    let ptr = unsafe { raw.as_ptr().add(1) as *const u64 };
    assert!(unsafe { node115_nonce_ring_is_ordered(ptr, 3, 0, 3) });
}
