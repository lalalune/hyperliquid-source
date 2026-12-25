#[cfg(test)]
#[test]
fn follower_demotion() {
    use std::mem::{offset_of, size_of};
    use std::num::NonZeroU32;
    type Row = (User, FollowerState);
    assert_eq!(size_of::<Time>(), 12);
    assert_eq!(offset_of!(FollowerState, last), 36);
    assert_eq!(size_of::<FollowerState>(), 48);
    assert_eq!(offset_of!(Row, 1), 24);
    assert_eq!(size_of::<Row>(), 72);
    assert_eq!(size_of::<Option<Row>>(), 72);
    for n in [0u8, 1, 11, 12, 31, 32, 33] {
        let rows = (0..n).map(|i| {
            let time = Time(NonZeroU32::new(1 + i as u32).unwrap(), [0, u32::MAX]);
            let mut state = FollowerState::new(time);
            state.share = f64::from(i);
            ([i; 20], state)
        });
        let mut map = L1Map::Large(rows.collect());
        let key = [u8::MAX; 20];
        let time = Time(NonZeroU32::MAX, [1, 2]);
        map.entry(key).or_insert(FollowerState::new(time)).share = 1.0;
        assert_eq!(map.is_large(), n >= 32);
        assert_eq!(map.len(), usize::from(n) + 1);
        for i in 0..n {
            let state = map.get(&[i; 20]).unwrap();
            assert_eq!(state.share, f64::from(i));
            assert_eq!(state.first.0.get(), 1 + i as u32);
            assert_eq!(state.last.0, state.first.0);
            assert_eq!(state.last.1, [0, u32::MAX]);
        }
        assert_eq!(map.get(&key).unwrap().last.0, NonZeroU32::MAX);
    }
}
