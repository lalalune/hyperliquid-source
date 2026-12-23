// MIT. Host fixtures only. Exercise both outer indices via take.
#[test]
fn pruning_representation() {
    for n in [1u8, 31, 32, 33, 65] {
        for victim in 0..n {
            let mut tracker = Tracker(
                [0; 3],
                L1Map::Large(
                    (0..n)
                        .map(|i| {
                            let row = Live([i.into(); 4], [i; 2], false, [i; 69]);
                            ([i; 20], L1Map::Small([(7, row)].into()))
                        })
                        .collect(),
                ),
                L1Map::Large(
                    (0..n)
                        .map(|i| {
                            (
                                [i; 20],
                                L1Map::Small([(7, Alt(i.into(), true, [i; 79]))].into()),
                            )
                        })
                        .collect(),
                ),
            );
            let u = [victim; 20];
            assert!(matches!(take(&mut tracker, u, 8), Err(Failure::Missing)));
            assert!(matches!(&tracker.1, L1Map::Large(_)));
            assert!(matches!(take(&mut tracker, u, 7), Ok(Record::Alt(a)) if a.0 == victim.into()));
            assert_eq!(tracker.1.len(), n as usize);
            assert_eq!(matches!(&tracker.2, L1Map::Large(_)), n >= 32);
            assert!(
                matches!(take(&mut tracker, u, 7), Ok(Record::Live(a)) if a.0 == [victim.into();4])
            );
            assert_eq!(matches!(&tracker.1, L1Map::Small(_)), n <= 32);
            let keep = (0..n).filter(|i| *i != victim);
            assert!(
                tracker
                    .1
                    .iter()
                    .map(|(k, m)| (*k, m.get(&7).unwrap().3))
                    .eq(keep.clone().map(|i| ([i; 20], [i; 69])))
            );
            assert!(
                tracker
                    .2
                    .iter()
                    .map(|(k, m)| (*k, m.get(&7).unwrap().2))
                    .eq(keep.map(|i| ([i; 20], [i; 79])))
            );
        }
    }
}
