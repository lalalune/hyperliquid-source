type Reverse = IndexMap<Account, Account>;

#[inline(never)]
pub fn blocked(map: &Reverse, key: &Account) -> bool {
    map.contains_key(key)
}
type Alternate =
    IndexMap<Account, Account, std::hash::BuildHasherDefault<std::hash::DefaultHasher>>;

#[test]
fn membership() {
    let mut map = Reverse::new();
    let key = || Account([5; 20]);
    assert!(!blocked(&map, &key()));
    map.insert(key(), Account([6; 20]));
    assert!(blocked(&map, &key()));
    assert!(!blocked(&map, &Account([6; 20])));
    for i in 0..20 {
        let mut k = key();
        k.0[i] ^= 1;
        assert!(!blocked(&map, &k));
        map.insert(k, key());
    }
    assert!(blocked(&map, &key()));
    assert!(!blocked(&map, &Account([6; 20])));
    map.swap_remove(&key());
    assert!(!blocked(&map, &key()));
    for i in 0..20 {
        let mut k = key();
        k.0[i] ^= 1;
        assert!(blocked(&map, &k));
    }
}
