use node115_referral_code::{
    index::{lookup_referrer, Representation},
    volume::{Allocations, SnapshotError::*},
};
#[test]
fn internal_hit_skips_children_and_invalid_paths_fail_closed() {
    let header: Vec<_> = [1u64 << 63, 1, 1, 32]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect();
    let mut node = [0; 0x468];
    node[0x456] = 1;
    node[0x378] = 9;
    node[0x460] = 2;
    let check = |slice: &[u8], x| {
        let mut key = [0; 20];
        key[0] = x;
        lookup_referrer(&header, &Allocations::from([(1, slice)]), &key)
    };
    let hit = check(&node, 9).unwrap();
    assert!(hit.occupied);
    assert_eq!(hit.representation, Representation::Tree);
    assert_eq!(check(&node, 10), Err(MissingAllocation));
    assert_eq!(check(&node, 8), Err(InvalidLayout));
    assert_eq!(check(&node[..0x457], 9), Err(Truncated));
    node[0x456] = 12;
    assert_eq!(check(&node, 9), Err(InvalidLayout));
}
