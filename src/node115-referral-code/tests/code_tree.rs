use node115_referral_code::{
    index::{lookup_code, Representation},
    volume::{Allocations, SnapshotError::*},
};

#[test]
fn tree_strings_check_remote_payload_only_when_needed() {
    let mut h = [0; 32];
    h[7] = 128;
    h[8] = 1;
    h[24] = 1;
    let check = |cap, len| {
        let mut leaf = [0; 0x1f0];
        leaf[0x1ee] = 1;
        leaf[8] = cap;
        leaf[16] = 9;
        leaf[24] = len;
        let mut m = Allocations::from([(1, leaf.as_slice())]);
        if cap == 3 {
            m.insert(9, b"ab");
        }
        lookup_code(&h, &m, "")
    };
    let empty = check(0, 0).unwrap();
    assert!(empty.occupied);
    assert_eq!(empty.representation, Representation::Deque);
    assert_eq!(check(1, 2), Err(InvalidLayout));
    assert_eq!(check(2, 2), Err(MissingAllocation));
    assert_eq!(check(3, 3), Err(Truncated));
}
