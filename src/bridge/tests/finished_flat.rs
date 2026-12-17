use bridge::state::{FinishedWithdrawals, FlatWithdrawalStop, WithdrawalHandoff};
use bridge::BridgeRequestKey;

fn key(address: u8, word: u64) -> BridgeRequestKey {
    let mut bytes = [0; 20];
    bytes[19] = address;
    BridgeRequestKey {
        address: bytes,
        word,
    }
}

#[test]
fn present_return_replaces_wrapped_value_and_preserves_caller_payload() {
    let mut map = FinishedWithdrawals::with_capacity(4);
    let mut old = [0xee; 12];
    let middle = key(1, 0);
    let last = key(1, u64::MAX);
    let first = key(0, u64::MAX);
    for (k, byte, head) in [(&first, 7, 3), (&last, 8, 3), (&middle, 9, 2)] {
        map.put(k, [byte; 12], &mut old).unwrap();
        assert_eq!(map.head(), head);
        assert_eq!(old[..4], [0; 4]);
        assert_eq!(old[4..], [0xee; 8]);
    }
    let mut out = [0; 112];
    let value = std::array::from_fn(|i| i as u8 + 1);
    let handoff = WithdrawalHandoff {
        key: last.clone(),
        prefix: [0; 32],
        tagged_lookup: [1; 33],
    };
    handoff.finish(
        &[0x22; 96],
        |k| map.put(k, value, &mut old).unwrap(),
        &mut out,
    );
    assert_eq!(old, [8; 12]);
    assert_eq!(out[3..35], [0x22; 32]);
    assert_eq!(
        map.entries().cloned().collect::<Vec<_>>(),
        [(first, [7; 12]), (middle, [9; 12]), (last, value)]
    );
}

#[test]
fn full_hit_precedes_conversion_and_growth_only_on_miss() {
    for capacity in [0, 1, 63, 64, 65] {
        let mut map = FinishedWithdrawals::with_capacity(capacity);
        let mut old = [0; 12];
        for i in 0..capacity.min(64) as u8 {
            let k = key(1, (i as u64 * 37) % 64);
            map.put(&k, [i; 12], &mut old).unwrap();
        }
        if capacity >= 64 {
            for (i, (k, v)) in map.entries().enumerate() {
                assert_eq!(k, &key(1, i as u64));
                assert_eq!(*v, [((i * 45) % 64) as u8; 12]);
            }
            assert_eq!(map.entries().count(), 64);
        }
        if capacity > 0 {
            map.put(&key(1, 0), [99; 12], &mut old).unwrap();
            assert_eq!(old, [0; 12]);
        }
        let before = map.clone();
        old.fill(0xab);
        let stop = map.put(&key(2, 0), [0; 12], &mut old).unwrap_err();
        assert_eq!(
            stop,
            if capacity >= 64 {
                FlatWithdrawalStop::ConvertToTree
            } else {
                FlatWithdrawalStop::Grow
            }
        );
        assert_eq!(map, before);
        assert_eq!(old, [0xab; 12]);
    }
}
