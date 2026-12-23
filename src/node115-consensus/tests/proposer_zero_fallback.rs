use node115_consensus::proposer::{build_schedule, prepare_weights};

fn addr(b: u8) -> [u8; 20] {
    [b; 20]
}

#[test]
fn zero_weight_member_gets_no_fallback_slot() {
    // Members are the two extra addresses. Total stake is 3022, so the
    // threshold is (3022 - 1000) / 2 = 1011: addr(1) adjusts to 0,
    // addr(3) adjusts to 10, and non-member addr(2) triples to 6000.
    let extra = [addr(1), addr(3)];
    let rows = [(addr(1), 1), (addr(2), 2000), (addr(3), 1021)];

    let prepared = prepare_weights(&[], &extra, &rows).unwrap();
    assert_eq!(prepared.threshold, 1011);
    assert_eq!(prepared.fallback, vec![(30, addr(3))]);

    let schedule = build_schedule(&[], &extra, &rows).unwrap();
    assert_eq!(schedule.len(), 6030);
    assert_eq!(schedule.iter().filter(|&&k| k == addr(1)).count(), 0);
    assert_eq!(schedule.iter().filter(|&&k| k == addr(2)).count(), 6000);
    assert_eq!(schedule.iter().filter(|&&k| k == addr(3)).count(), 30);
}
