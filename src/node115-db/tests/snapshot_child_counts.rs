//! Counts bound to #115 lower root constructor tables by RE-009-i3910-a-child-census.
use node115_db::snapshot_root::SnapshotRoot;
use std::io::Sink;

fn check<const N: usize>() {
    let SnapshotRoot::Children(mut slots) = SnapshotRoot::<Sink>::children::<N>() else {
        panic!("expected children");
    };
    assert_eq!(slots.len(), N);
    assert_eq!(slots.capacity(), N);
    assert!(slots.iter().all(Option::is_none));
    if N > 0 {
        slots[N - 1] = Some(SnapshotRoot::children::<0>());
        assert!(slots[..N - 1].iter().all(Option::is_none));
        assert!(matches!(slots[N - 1], Some(SnapshotRoot::Children(ref v)) if v.is_empty()));
    }
}

#[test]
fn lower_constructor_counts_and_last_slot_independence() {
    check::<0>();
    check::<1>();
    check::<2>();
    check::<3>();
    check::<4>();
    check::<5>();
    check::<6>();
    check::<12>();
    check::<15>();
    check::<16>();
    check::<26>();
}
