use node115_referral_code::{
    index::{code, registration_reply, Entry},
    volume::{Allocations, SnapshotError::*},
};

#[test]
fn skips_unreached_storage() {
    let mut state = vec![0; 0x118];
    state[0xf8] = 1;
    state[0x100] = 7;
    state[0x110] = 1;
    let mut reward = vec![0; 0xc0];
    reward[0xa0] = 1;
    reward[0xa8] = 8;
    reward[0xb8] = 1;
    let mut row = [0; 56];
    row[8..16].copy_from_slice(&1000000u64.to_le_bytes());
    let addr = [5; 104];
    let m = Allocations::from([(7, addr.as_slice()), (8, row.as_slice())]);
    let check =
        |user, req: &str, r| registration_reply(&state, &[user; 20], req, r, &m).map(|v| v.error);
    assert_eq!(check(5, &"é".repeat(51), Some(&[])), Ok(Some(0x158)));
    assert_eq!(check(5, "", None), Ok(Some(0xa9)));
    assert_eq!(check(5, "", Some(&reward)), Ok(Some(0xa8)));
    assert_eq!(check(6, "", Some(&reward)), Err(Truncated));
}

#[test]
fn key_storage_boundaries() {
    let mut h = [0; 32];
    h[0] = 1;
    h[8] = 7;
    h[24] = 1;
    let probe = |cap, len| {
        let mut row = [0; 48];
        row[0] = cap;
        row[8] = 8;
        row[16] = len;
        let mut m = Allocations::from([(7, row.as_slice())]);
        if cap == 3 {
            m.insert(8, b"hi");
        }
        code(&h, &m, "")
    };
    assert_eq!(probe(0, 0), Ok(Entry::Occupied(0)));
    assert_eq!(probe(1, 1), Err(MissingAllocation));
    assert_eq!(probe(1, 2), Err(InvalidLayout));
    assert_eq!(probe(3, 3), Err(Truncated));
}
