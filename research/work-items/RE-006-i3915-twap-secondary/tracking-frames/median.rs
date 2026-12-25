// MIT. Force a 12-key sequential insertion split, then request each possible victim.
// The 33-account case stays large after the first successful removal.
#[test]
fn tracking_returns_victim_and_keeps_predecessor() {
    for n in [12u8, 33, 96] {
        for victim in 0..n {
            let mut live = std::collections::BTreeMap::new();
            let mut alt = std::collections::BTreeMap::new();
            for i in 0..n {
                let key = [i; 20];
                let id = u64::from(i) + 1;
                let l = Live([id; 4], [i; 2], true, [i; 69]);
                live.insert(key, L1Map::Small([(id, l)].into()));
                alt.insert(key, L1Map::Small([(id, Alt(id, false, [i; 79]))].into()));
            }
            let mut t = Tracker([0; 3], L1Map::Large(live), L1Map::Large(alt));
            let user = [victim; 20];
            let id = u64::from(victim) + 1;
            assert!(matches!(take(&mut t, user, id), Ok(Record::Alt(v)) if v.2 == [victim; 79]));
            assert_eq!(t.1.len(), usize::from(n));
            assert!(matches!(take(&mut t, user, id), Ok(Record::Live(v)) if v.3 == [victim; 69]));
            assert!(matches!(take(&mut t, user, id), Err(Failure::Missing)));
            for key in (0..n).filter(|i| *i != victim).rev() {
                let id = u64::from(key) + 1;
                let user = [key; 20];
                assert_eq!(t.1.get(&user).unwrap().get(&id).unwrap().0, [id; 4]);
                assert_eq!(t.2.get(&user).unwrap().get(&id).unwrap().0, id);
            }
            assert_eq!(t.1.len(), usize::from(n - 1));
            assert_eq!(t.2.len(), usize::from(n - 1));
        }
    }
}
