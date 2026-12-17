use node115_digest_reference_handoff::{timer::*, *};

fn slot(h: u64, sec: u32) -> [u8; 24] {
    let mut raw = [0; 24];
    raw[..8].copy_from_slice(&h.to_le_bytes());
    raw[8] = 20;
    raw[12..16].copy_from_slice(&sec.to_le_bytes());
    raw[20..].fill(h as u8);
    raw
}

#[test]
fn wraps_and_swaps_whole_slots_on_miss() {
    let mut slots = [slot(4, 1), slot(5, 0), slot(6, 2), [255; 24], slot(3, 0)];
    let mut pending = PendingRing {
        slots: &mut slots,
        head: 4,
        len: 4,
    };
    let result = TrackerProjection::default()
        .replay_pending_ring(
            &mut pending,
            Clock(20, 60, 0),
            60.,
            &Registry::new(),
            0,
            &Default::default(),
        )
        .unwrap();
    assert!(result.sink_pairs.is_empty());
    assert_eq!((pending.head, pending.len), (4, 2));
    assert_eq!(
        slots,
        [slot(6, 2), slot(5, 0), slot(3, 0), [255; 24], slot(4, 1)]
    );
}

#[test]
fn reject_before_any_swaps() {
    let original = [slot(0, 0), slot(1, 1), slot(2, 86400)];
    for (head, len) in [(3, 1), (0, 4), (0, 3)] {
        let mut slots = original;
        let mut pending = PendingRing {
            slots: &mut slots,
            head,
            len,
        };
        let mut tracker = TrackerProjection::default();
        tracker.ready.push(ReferenceRow {
            height: 1,
            digest: [0; 32],
            members: Default::default(),
        });
        assert!(
            tracker
                .replay_pending_ring(
                    &mut pending,
                    Clock(20, 60, 0),
                    60.,
                    &Registry::new(),
                    0,
                    &Default::default()
                )
                .is_none()
        );
        assert_eq!(tracker.ready.len(), 1);
        assert_eq!(pending.len, len);
        assert_eq!(slots, original);
    }
}
