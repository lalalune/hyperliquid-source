use node115_wide_byte_select::{ByteStep, InvalidBuffer, ScratchEffect, dispatch_byte};

#[test]
fn borrow_precedes_depth_and_storage_checks() {
    for depth in [0, 1, 2] {
        assert_eq!(
            dispatch_byte(&mut [], depth, 100, 2),
            Ok(ByteStep {
                next_ip: 101,
                gas_after_sub: u64::MAX,
                depth_after: depth,
                status: 0x20,
                scratch: ScratchEffect::Untouched,
            })
        );
    }
    assert_eq!(dispatch_byte(&mut [], 1, 100, 3).unwrap().status, 0x2c);
    assert_eq!(
        dispatch_byte(&mut [], 2, 100, 3),
        Err(InvalidBuffer {
            requested_depth: 2,
            available_slots: 0,
        })
    );
}

#[test]
fn exact_charge_enters_leaf_once() {
    let mut slots = [[0xab; 32], [0; 32]];
    slots[0][0] = 0x80;
    slots[1][0] = 31;
    let before = slots;
    dispatch_byte(&mut slots, 2, 4, 0).unwrap();
    assert_eq!(slots, before);
    assert_eq!(
        dispatch_byte(&mut slots, 2, 4, 3),
        Ok(ByteStep {
            next_ip: 5,
            gas_after_sub: 0,
            depth_after: 1,
            status: 0,
            scratch: ScratchEffect::Zeroed24Bytes,
        })
    );
    assert_eq!(slots[0][0], 0x80);
    assert_eq!(slots[0][1..], [0; 31]);
    assert_eq!(slots[1], before[1]);
}
