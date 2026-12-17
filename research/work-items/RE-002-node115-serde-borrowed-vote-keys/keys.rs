//! Synthetic MessagePack inputs for the original reader harness.
use alt_state_decode::{QuorumStatus, UniqueKeyState, VoteTrackerInner};
type Key = UniqueKeyState<u8, u8, u8, u8>;
type Vote = VoteTrackerInner<u8, u8, u8, u8, u8, u8>;

fn map(rows: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = vec![0x80 + rows.len() as u8];
    for (key, value) in rows {
        out.extend_from_slice(&[0xc4, key.len() as u8]);
        out.extend_from_slice(key);
        out.extend_from_slice(value);
    }
    out
}

fn check_boundaries<T: serde::de::DeserializeOwned>(rows: &[(&[u8], &[u8])]) {
    let input = map(rows);
    let parse = |bytes: &[u8]| rmp_serde::from_slice::<T>(bytes);
    assert!(parse(&input).is_ok());
    for end in 0..input.len() {
        assert!(parse(&input[..end]).is_err());
    }
    for (i, (key, value)) in rows.iter().copied().enumerate() {
        let mut duplicate = rows.to_vec();
        duplicate.push((key, value));
        assert!(parse(&map(&duplicate)).is_err());
        let mut changed = rows.to_vec();
        for count in 0..key.len() {
            changed[i] = (&key[..count], value);
            assert!(parse(&map(&changed)).is_err());
        }
        for pos in 0..key.len() {
            let mut bad = key.to_vec();
            bad[pos] ^= 1;
            let mut changed = rows.to_vec();
            changed[i] = (&bad, value);
            assert!(parse(&map(&changed)).is_err());
        }
    }
    for other in [b"".as_slice(), b"unknown", b"\xff", b"name\0", b"qst\0"] {
        let mut more = rows.to_vec();
        more.push((other, &[0xc0]));
        assert!(parse(&map(&more)).is_ok());
    }
}

#[test]
fn unique_key_state() {
    let rows: &[(&[u8], &[u8])] = &[(b"vts", &[0x90]), (b"qst", b"\xa1N")];
    let value = rmp_serde::from_slice::<Key>(&map(rows)).unwrap();
    assert!(matches!(value.qst, QuorumStatus::N));
    check_boundaries::<Key>(rows);
}

#[test]
fn vote_tracker_inner() {
    let rows: &[(&[u8], &[u8])] = &[(b"i", &[0x90]), (b"name", b"\xa1x"), (b"hsc", &[7])];
    let value = rmp_serde::from_slice::<Vote>(&map(rows)).unwrap();
    assert_eq!(value.name, "x");
    assert_eq!(value.hsc, 7);
    check_boundaries::<Vote>(rows);
}
