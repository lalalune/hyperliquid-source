#[path = "../ring_growth.rs"]
mod growth;
#[path = "../ring.rs"]
mod ring;

fn row(i: usize) -> [u8; 32] {
    core::array::from_fn(|j| ((i * 37 + j * 11) % 251) as u8)
}

#[test]
fn all_small_growths_preserve_physical_and_logical_rows() {
    for cap in 0..=32 {
        for head in 0..cap.max(1) {
            for len in 0..=cap {
                let mut slots: Vec<_> = (0..(2 * cap).max(4)).map(row).collect();
                let before = slots.clone();
                let mut new_head = head;
                let plan =
                    growth::relocate_after_growth(&mut slots, cap, &mut new_head, len).unwrap();
                let mut expected = before.clone();
                // Independent oracle: wrapped high part moves on a shortest-side tie;
                // otherwise the low part is appended at the old capacity.
                let high = len.min(cap - head);
                let low = len - high;
                let expected_head = if low > 0 && high <= low {
                    slots.len() - high
                } else {
                    head
                };
                for logical in 0..len {
                    let src = (head + logical) % cap;
                    let dst = (expected_head + logical) % slots.len();
                    expected[dst] = before[src];
                }
                assert_eq!(new_head, expected_head);
                assert_eq!(plan.capacity, slots.len());
                assert_eq!(slots, expected, "cap={cap} head={head} len={len}");
                // Full rings now support every insertion index using the prior recovery.
                if len == cap {
                    for index in 0..=len {
                        let mut inserted = slots.clone();
                        let mut ih = new_head;
                        let mut il = len;
                        let at =
                            ring::insert_spare(&mut inserted, &mut ih, &mut il, index, [255; 32])
                                .unwrap();
                        let mut logical: Vec<_> =
                            (0..len).map(|j| before[(head + j) % cap]).collect();
                        logical.insert(index, [255; 32]);
                        assert_eq!(at, (ih + index) % inserted.len());
                        assert_eq!(il, len + 1);
                        for (j, value) in logical.iter().enumerate() {
                            assert_eq!(&inserted[(ih + j) % inserted.len()], value);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn capacity_boundaries_and_errors_are_atomic() {
    use growth::GrowthStop::*;
    assert_eq!(growth::growth_plan(0, 0, 0).unwrap().capacity, 4);
    assert_eq!(growth::growth_plan(1, 0, 1).unwrap().capacity, 4);
    assert_eq!(growth::growth_plan(2, 0, 2).unwrap().capacity, 4);
    assert_eq!(growth::growth_plan(3, 0, 3).unwrap().capacity, 6);
    let max = ((isize::MAX as usize) - 7) / 32;
    assert!(growth::growth_plan(max / 2, 0, max / 2).is_ok());
    assert_eq!(
        growth::growth_plan(max / 2 + 1, 0, 0),
        Err(CapacityOverflow)
    );
    assert_eq!(growth::growth_plan(usize::MAX, 0, 0), Err(CapacityOverflow));
    for (cap, h, len, error) in [
        (0, 1, 0, InvalidLayout),
        (3, 3, 1, InvalidLayout),
        (3, 0, 4, InvalidLayout),
        (3, 0, 0, WrongAllocationLength),
    ] {
        let mut slots = [row(0); 5];
        let before = slots;
        let mut head = h;
        assert_eq!(
            growth::relocate_after_growth(&mut slots, cap, &mut head, len),
            Err(error)
        );
        assert_eq!(slots, before);
        assert_eq!(head, h);
    }
}
