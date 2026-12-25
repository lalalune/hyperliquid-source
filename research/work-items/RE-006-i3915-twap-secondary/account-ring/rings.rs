// MIT. Check which side moves using the observable deque slice split.
#[test]
fn user_ring_tie_and_wrap() {
    use std::collections::VecDeque;
    fn key(i: u8) -> User {
        let mut k = [255; 20];
        k[0] = if i < 4 { 127 } else { 128 };
        k[19] = 2 * (i % 4);
        k
    }
    fn ring<T>(head: usize, n: usize, row: impl Fn(u8) -> T) -> L1Map<User, T> {
        let mut v = VecDeque::with_capacity(8);
        for _ in 0..head {
            v.push_back((key(0), row(0)));
            v.pop_front();
        }
        v.extend((0..n as u8).map(|i| (key(i), row(i))));
        assert_eq!(v.capacity(), 8);
        assert_eq!(v.as_slices().0.len(), n.min(8 - head));
        L1Map::Small(v)
    }
    for n in [7usize, 8] {
        for head in 0..8 {
            for victim in 0..n {
                let mut t = Tracker(
                    [0; 3],
                    ring(head, n, |i| {
                        L1Map::Small([(5, Live([i.into(); 4], [0; 2], false, [i; 69]))].into())
                    }),
                    ring(head, n, |i| {
                        L1Map::Small([(5, Alt(i.into(), true, [i; 79]))].into())
                    }),
                );
                let u = key(victim as u8);
                let mut missing = u;
                missing[19] += 1;
                assert!(matches!(take(&mut t, missing, 5), Err(Failure::Missing)));
                assert!(matches!(take(&mut t,u,5),Ok(Record::Alt(v)) if v.2==[victim as u8;79]));
                assert!(matches!(take(&mut t,u,5),Ok(Record::Live(v)) if v.3==[victim as u8;69]));
                let (L1Map::Small(l), L1Map::Small(a)) = (t.1, t.2) else {
                    panic!()
                };
                let next = (head + usize::from(victim <= n - 1 - victim)) % 8;
                for split in [a.as_slices().0.len(), l.as_slices().0.len()] {
                    assert_eq!(split, (n - 1).min(8 - next));
                }
                let kept = (0..n as u8).filter(|&i| i != victim as u8);
                assert!(
                    a.iter()
                        .map(|(k, m)| (*k, m.get(&5).unwrap().2))
                        .eq(kept.clone().map(|i| (key(i), [i; 79])))
                );
                assert!(
                    l.iter()
                        .map(|(k, m)| (*k, m.get(&5).unwrap().3))
                        .eq(kept.map(|i| (key(i), [i; 69])))
                );
            }
        }
    }
}
