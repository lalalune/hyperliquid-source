use node115_digest_vote_admission::support::{Payload, SupportMap};

#[test]
fn representation_depends_on_history_and_hit() {
    let mut map = SupportMap::<[u8; 20]>::Tree(Default::default());
    for x in 0..64 {
        assert_eq!(map.insert([x; 20], Payload([x; 72])), None);
        assert!(matches!(&map, SupportMap::Flat(rows) if rows.len() == x as usize + 1));
    }
    assert_eq!(
        map.insert([31; 20], Payload([91; 72])),
        Some(Payload([31; 72]))
    );
    assert!(matches!(map, SupportMap::Flat(_)));
    assert_eq!(map.insert([64; 20], Payload([64; 72])), None);
    let SupportMap::Tree(rows) = &mut map else {
        panic!()
    };
    assert_eq!(rows.len(), 65);
    rows.retain(|key, _| key[0] < 32);
    assert_eq!(
        map.insert([31; 20], Payload([92; 72])),
        Some(Payload([91; 72]))
    );
    let SupportMap::Tree(rows) = &mut map else {
        panic!()
    };
    rows.remove(&[0; 20]);
    assert_eq!(
        map.insert([31; 20], Payload([93; 72])),
        Some(Payload([92; 72]))
    );
    assert!(
        matches!(map, SupportMap::Flat(rows) if rows.len() == 31 && rows[30].value == Payload([93;72]))
    );
}
