use node115_two_span_projection::{projected_total, ProjectionError::*};

#[test]
fn wrapped_order_and_distinct_exits() {
    let mut slots = [[0u8; 80]; 3];
    slots[0][0] = 2;
    slots[0][58] = 1;
    slots[1][0] = 4;
    slots[2][24..32].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(projected_total(0, 1, &slots, 2, 2), Err(InitialBorrow));
    assert_eq!(projected_total(1, 0, &slots, 2, 1), Err(FinalCarry));
    assert_eq!(projected_total(1, 0, &slots, 2, 2), Err(ByteBorrow));
    slots[0][59] = 2;
    assert_eq!(projected_total(1, 0, &slots, 2, 3), Err(FoldCarry));
    assert_eq!(projected_total(0, 0, &slots, 1, 1), Err(UnknownTag));
    assert_eq!(projected_total(0, 0, &slots, 3, 1), Err(InvalidRange));
    assert_eq!(projected_total(0, 0, &slots, 0, 4), Err(InvalidRange));
    assert_eq!(projected_total(9, 4, &[], 0, 0), Ok(5));
}
