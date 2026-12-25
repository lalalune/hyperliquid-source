use node115_vote_eligibility::{History, KeySet, Lookup, Snapshot};

#[test]
fn explicit_selection_and_reused_result_storage() {
    let key = std::array::from_fn(|i| 255 - i as u8);
    let set = KeySet::Tree([(key, [7; 20])].into());
    let snap = Snapshot {
        selector: 9,
        history: History::Tree([(8, set)].into()),
    };
    let hit = snap.key_for_address_at(8, &[7; 20]);
    assert_eq!(hit, Lookup::Found(key));
    let mut buf = [0; 34];
    hit.write_result_prefix(&mut buf);
    assert_eq!(&buf[..2], &[0xa2, 1]);
    assert_eq!(&buf[2..], &key);
    snap.key_for_address_at(8, &[6; 20])
        .write_result_prefix(&mut buf);
    assert_eq!(&buf[..2], &[0x2b, 0]);
    assert_eq!(&buf[2..], &key);
    assert!(!snap.eligible(&key));
    snap.key_for_address(&[7; 20]).write_result_prefix(&mut buf);
    assert_eq!(&buf[..2], &[0x9b, 0]);
    assert_eq!(&buf[2..8], &key[..6]);
    assert_eq!(&buf[8..16], &[0; 8]);
    assert_eq!(&buf[16..], &key[14..]);
}
