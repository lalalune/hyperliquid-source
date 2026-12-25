// MIT. Compile beside the existing secondary probe as a test crate only.

#[test]
fn wrapped_removal() {
    use std::collections::VecDeque;
    let keys = [0, 1, 2, 7, 8, 1 << 63, u64::MAX - 1, u64::MAX];
    assert_eq!(size_of::<(u64, Live)>(), 112);
    for head in 0..keys.len() {
        for id in keys.into_iter().chain([3, (1 << 63) - 1]) {
            let mut alt = VecDeque::with_capacity(keys.len());
            let mut live = VecDeque::with_capacity(keys.len());
            for _ in 0..head {
                alt.push_back((0, Alt(0, false, [0; 79])));
                live.push_back((0, Live([0; 4], [0; 2], false, [0; 69])));
                alt.pop_front();
                live.pop_front();
            }
            for (n, k) in keys.into_iter().enumerate() {
                alt.push_back((k, Alt(k, true, [n as u8; 79])));
                live.push_back((k, Live([k; 4], [1; 2], true, [n as u8; 69])));
            }
            assert_eq!(alt.as_slices().1.len(), head);
            assert_eq!(live.as_slices().1.len(), head);
            let mut a = L1Map::Small(alt);
            let mut b = L1Map::Small(live);
            let found = keys.iter().position(|&k| k == id);
            assert_eq!(
                a.remove(&id).map(|x| (x.0, x.2)),
                found.map(|i| (id, [i as u8; 79]))
            );
            assert_eq!(
                b.remove(&id).map(|x| (x.0, x.3)),
                found.map(|i| ([id; 4], [i as u8; 69]))
            );
            let (L1Map::Small(a), L1Map::Small(b)) = (a, b) else {
                panic!()
            };
            let expected = keys.into_iter().enumerate().filter(|&(_, k)| k != id);
            assert!(
                a.into_iter()
                    .map(|(k, x)| (k, x.0, x.1, x.2))
                    .eq(expected.clone().map(|(i, k)| (k, k, true, [i as u8; 79])))
            );
            assert!(
                b.into_iter()
                    .map(|(k, x)| (k, x.0, x.1, x.2, x.3))
                    .eq(expected.map(|(i, k)| (k, [k; 4], [1; 2], true, [i as u8; 69])))
            );
        }
    }
}
