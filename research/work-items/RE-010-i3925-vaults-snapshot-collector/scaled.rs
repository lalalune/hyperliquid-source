#[cfg(test)]
#[test]
fn scaled_snapshots() {
    use std::collections::VecDeque;
    let time = Time(std::num::NonZeroU32::MAX, [0, 0]);
    for n in [0u8, 1, 2, 4, 5, 11, 12, 32, 63, 64, 65, 128] {
        let rows = || {
            (0..n).map(|i| {
                let mut state = FollowerState::new(time);
                state.share = f64::from(i) - 0.5;
                ([i; 20], state)
            })
        };
        let mut ring = VecDeque::with_capacity(usize::from(n));
        if n > 1 {
            for _ in 0..n {
                ring.push_back(([0; 20], FollowerState::new(time)));
            }
            ring.pop_front();
            ring.truncate(0);
        }
        ring.extend(rows());
        if n > 1 {
            assert!(!ring.as_slices().1.is_empty());
        }
        for map in [L1Map::Small(ring), L1Map::Large(rows().collect())] {
            for scale in [-2.0, 0.0, 3.5] {
                let snapshot = L1Map::from_follower(Scaled(map.iter(), &scale));
                assert_eq!(snapshot.len(), usize::from(n));
                assert_eq!(snapshot.is_large(), n > 64);
                for (i, (user, amount)) in snapshot.into_iter().enumerate() {
                    assert_eq!(user, [i as u8; 20]);
                    assert_eq!(amount.to_bits(), ((i as f64 - 0.5) * scale).to_bits());
                }
            }
        }
    }
}
