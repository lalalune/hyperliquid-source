//! Error frontiers from RE-004-node115-part-assets-15-proof/offline.log.
use node115_spot_scalar_conversions::{GrowthStop, QueueStorage};

#[test]
fn capacity_frontier_precedes_allocator() {
    let mut queue = QueueStorage {
        capacity: 115_292_150_460_684_698,
        buffer: 0x1000,
    };
    let original = queue;
    assert_eq!(
        queue.grow(|_, _| panic!("unexpected allocation")),
        Err(GrowthStop::Capacity)
    );
    assert_eq!(queue, original);

    queue.capacity -= 1;
    let before = queue;
    assert_eq!(
        queue.grow(|old, bytes| {
            assert_eq!(old, Some(0x1000));
            assert_eq!(bytes, 9_223_372_036_854_775_760);
            0
        }),
        Err(GrowthStop::Allocation {
            alignment: 8,
            bytes: 9_223_372_036_854_775_760,
        })
    );
    assert_eq!(queue, before);
}

#[test]
fn first_growth_and_in_place_reallocation() {
    let mut queue = QueueStorage {
        capacity: 0,
        buffer: 8,
    };
    queue
        .grow(|old, bytes| {
            assert_eq!((old, bytes), (None, 160));
            0x1000
        })
        .unwrap();
    assert_eq!((queue.capacity, queue.buffer), (4, 0x1000));
    queue
        .grow(|old, bytes| {
            assert_eq!((old, bytes), (Some(0x1000), 320));
            old.unwrap()
        })
        .unwrap();
    assert_eq!((queue.capacity, queue.buffer), (8, 0x1000));
}
