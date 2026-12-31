#[test]
fn legacy_replay_and_sparse_reservations_are_canonical() {
    let mut replay = ReplayLedger::sample();
    let old = replay.encode();
    assert_ne!(old[0], 0xff);
    assert_eq!(ReplayLedger::decode(&mut old.as_slice()).unwrap(), replay);
    replay.set_reserved([7; 20], u64::MAX);
    let extended = replay.encode();
    assert_eq!(extended[0], 0xff);
    assert_eq!(&extended[1..=old.len()], &old);
    assert_eq!(ReplayLedger::decode(&mut extended.as_slice()).unwrap(), replay);
    for end in 1..extended.len() {
        assert!(ReplayLedger::decode(&mut &extended[..end]).is_err(), "{end}");
    }
    let row = ([7u8; 20], 1u64);
    for bad in [vec![], vec![row, row], vec![(row.0, 0)], vec![([3; 20], 1)]] {
        let mut invalid = extended[..=old.len()].to_vec();
        put(&mut invalid, bad);
        assert!(ReplayLedger::decode(&mut invalid.as_slice()).is_err());
    }
    replay.set_reserved([7; 20], 0);
    assert_eq!(replay.encode(), old);
}
