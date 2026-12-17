#[path = "../compact_history.rs"]
mod compact_history;
use compact_history::CompactHistory;
use node115_validator_unregister::*;

fn header(cap: u64, head: u64, len: u64) -> [u8; 32] {
    let mut h = [0xa5; 32];
    h[..8].copy_from_slice(&cap.to_le_bytes());
    h[16..24].copy_from_slice(&head.to_le_bytes());
    h[24..].copy_from_slice(&len.to_le_bytes());
    h
}

#[test]
fn physical_history_matches_logical_transition() {
    let action = [1; 20];
    let related = [2; 20];
    for cap in 0..=17usize {
        let slots: Vec<_> = (0..cap)
            .map(|i| {
                let mut slot = [0xcc; 80];
                slot[..8].copy_from_slice(&(u64::MAX - i as u64).to_le_bytes());
                slot
            })
            .collect();
        for head in 0..cap.max(1) {
            for len in 0..=cap {
                let snapshot = CompactHistory::from_snapshot(
                    &header(cap as u64, head as u64, len as u64),
                    &slots,
                )
                .unwrap();
                let mut state = State::default();
                state.validators.insert(
                    action,
                    Validator {
                        related_key: related,
                        payload: vec![],
                    },
                );
                state.history.push(HistoryRow {
                    key: 77,
                    payload: vec![9],
                });
                let mut logical = state.clone();
                logical.history = (0..cap)
                    .cycle()
                    .skip(head)
                    .take(len)
                    .map(|i| HistoryRow {
                        key: u64::MAX - i as u64,
                        payload: vec![],
                    })
                    .collect();
                assert_eq!(unregister(&mut logical, action), Status::Accepted);
                state.history[0].key = snapshot.last_key();
                logical.history = state.history.clone();
                assert_eq!(unregister(&mut state, action), Status::Accepted);
                assert_eq!(state, logical, "{cap}/{head}/{len}");
            }
        }
    }
}

#[test]
fn invalid_snapshot_dimensions() {
    for h in [
        header(1 << 63, 0, 0),
        header(2, 0, 1),
        header(1, 1, 1),
        header(1, 0, 2),
    ] {
        assert!(CompactHistory::from_snapshot(&h, &[[0; 80]]).is_none());
    }
    assert!(CompactHistory::from_snapshot(&header(0, 1, 0), &[]).is_none());
}
