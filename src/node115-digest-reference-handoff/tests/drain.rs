use node115_digest_reference_handoff::{ReferenceRow, TrackerProjection};

#[test]
fn drain_transfers_even_a_spare_or_fully_filtered_allocation() {
    for len in 0..=6 {
        for mask in 0..1u64 << len {
            let mut ready = Vec::with_capacity(128);
            for i in 0..len {
                ready.push(ReferenceRow {
                    height: 6 - i,
                    digest: [i as u8; 32],
                    members: if mask & (1 << i) == 0 {
                        Default::default()
                    } else {
                        [[i as u8; 20]].into()
                    },
                });
            }
            let buffer = (ready.as_ptr(), ready.capacity());
            let mut tracker = TrackerProjection {
                ready,
                ..Default::default()
            };
            let rows = tracker.drain_ready();
            assert_eq!(tracker.ready.capacity(), 0);
            assert_eq!((rows.as_ptr(), rows.capacity()), buffer);
            assert_eq!(rows.len(), mask.count_ones() as usize);
            for (row, i) in rows.iter().zip((0..len).filter(|i| mask & (1 << i) != 0)) {
                assert_eq!(row.height, 6 - i);
                assert_eq!(row.digest, [i as u8; 32]);
                assert_eq!(row.members, [[i as u8; 20]].into());
            }
        }
    }
}
