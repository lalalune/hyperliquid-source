#[path = "../ring.rs"]
mod ring;
use node115_indirect_triplet_insert::Record;
use ring::{project_ring, Dispatch};

#[test]
fn equal_keys_straddle_wrap_and_follow_signed_minimum() {
    let mut slots = [[0; 120]; 4];
    slots[1][32..36].copy_from_slice(&i32::MIN.to_le_bytes());
    let mut out = [Record { payload: 0, key: 0 }; 3];
    assert_eq!(project_ring(&slots, 7, &mut out), Dispatch::Inserted);
    assert_eq!(
        out.map(|r| (r.payload, r.key)),
        [(120, 2), (360, 0), (0, 1)]
    );
}

#[test]
fn dispatch_boundaries() {
    let slots = [[0; 120]; 21];
    let mut out = [Record { payload: 0, key: 0 }; 21];
    assert_eq!(project_ring(&[], 0, &mut []), Dispatch::Bypass);
    assert_eq!(project_ring(&slots, 20, &mut out[..1]), Dispatch::Bypass);
    assert_eq!(out[0].payload, 2400);
    assert_eq!(project_ring(&slots, 20, &mut out[..2]), Dispatch::Inserted);
    assert_eq!(project_ring(&slots, 20, &mut out[..20]), Dispatch::Inserted);
    let before = out;
    assert_eq!(project_ring(&slots, 0, &mut out), Dispatch::Large);
    assert_eq!(out, before);
}
