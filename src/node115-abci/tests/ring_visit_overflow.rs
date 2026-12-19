use node115_abci::abci_hash::signature_tracker::ring_visit_indices;

#[test]
fn ring_visit_indices_does_not_overflow_or_repeat_slot_near_u64_max() {
    let cap = usize::MAX;
    let head = (cap as u64) - 1;
    assert_eq!(ring_visit_indices(cap, head, 3), Some(vec![cap - 1, 0, 1]));

    // When head == capacity, first reduces to 0; when head == 2 * capacity, first == capacity -> starts at 0.
    assert_eq!(ring_visit_indices(cap, cap as u64, 3), Some(vec![0, 1, 2]));
    assert_eq!(ring_visit_indices(4, 8, 3), Some(vec![0, 1, 2]));
}
