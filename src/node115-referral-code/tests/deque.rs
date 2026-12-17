use node115_referral_code::{volume::*, *};

fn header(capacity: u64, head: u64, len: u64) -> [u8; 192] {
    let mut row = [0; 192];
    for (slot, value) in row[160..]
        .chunks_exact_mut(8)
        .zip([capacity, 17, head, len])
    {
        slot.copy_from_slice(&value.to_le_bytes());
    }
    row
}

#[test]
fn wrapped_gate_and_precedence() {
    let mut slots = [255; 168];
    slots[120..128].copy_from_slice(&999999u64.to_le_bytes());
    slots[8..16].copy_from_slice(&1u64.to_le_bytes());
    let memory = Allocations::from([(17, &slots[..])]);
    let mut state = State::default();
    let user = [7; 20];
    let short = header(3, 2, 1);
    let full = header(3, 2, 2);
    assert_eq!(
        register_snapshot(&mut state, user, &"x".repeat(101), |_| panic!(), &memory)
            .unwrap()
            .error,
        Some(0x158)
    );
    for row in [None, Some(&short[..])] {
        assert_eq!(
            register_snapshot(&mut state, user, "A", |_| row, &memory)
                .unwrap()
                .error,
            Some(0xa9)
        );
        assert_eq!(state, State::default());
    }
    assert_eq!(total(&full, &memory), Ok(1_000_000));
    assert_eq!(
        register_snapshot(
            &mut state,
            user,
            "A",
            |key| {
                assert_eq!(*key, user);
                Some(&full)
            },
            &memory
        )
        .unwrap()
        .tag,
        14
    );
    assert_eq!(state.codes["A"], user);
    assert_eq!(state.referrers[&user].configured_quota, 0);
    let old = state.clone();
    for (row, error) in [(&short, 0xa9), (&full, 0xa8)] {
        assert_eq!(
            register_snapshot(&mut state, user, "B", |_| Some(row), &memory)
                .unwrap()
                .error,
            Some(error)
        );
        assert_eq!(state, old);
    }
}

#[test]
fn snapshot_bounds_and_saturation() {
    let slots = [255; 112];
    let memory = Allocations::from([(17, &slots[..])]);
    assert_eq!(total(&header(2, 1, 2), &memory), Ok(u64::MAX));
    assert_eq!(total(&header(0, 0, 0), &Allocations::new()), Ok(0));
    for (row, error) in [
        (header(2, 2, 1), SnapshotError::InvalidLayout),
        (header(2, 1, 3), SnapshotError::InvalidLayout),
        (header(3, 1, 2), SnapshotError::Truncated),
    ] {
        let mut state = State::default();
        assert_eq!(
            register_snapshot(&mut state, [0; 20], "A", |_| Some(&row), &memory),
            Err(error)
        );
        assert_eq!(state, State::default());
    }
}
