use exchange::{
    orchestrator::Exchange,
    outcome::{REJECTED, SUCCESS},
};

#[test]
fn diagnostics_precede_insertion_and_repeat_for_duplicates() {
    let mut exchange = Exchange::new();
    let state = &mut exchange.outcome;
    let mut count = 0;
    for i in 0..20 {
        let mut address = [0; 20];
        address[i] = 1;
        for already_present in [false, true] {
            let result = state.record_status(0x24, Some(address), |before, code| {
                assert!(before.flagged);
                assert_eq!(code, 4);
                assert_eq!(before.affected.contains(&address), already_present);
                count += 1;
            });
            assert_eq!(result, REJECTED);
            assert_eq!(state.affected.len(), i + 1);
        }
    }
    assert_eq!(count, 40);
    let before = state.clone();
    let result = state.record_status(0x25, Some([255; 20]), |_, _| panic!());
    assert_eq!(result, SUCCESS);
    assert_eq!(state, &before);
}

#[test]
fn absent_and_zero_addresses_still_signal_rejection() {
    let mut exchange = Exchange::new();
    let state = &mut exchange.outcome;
    for address in [None, Some([0; 20])] {
        for status in 0..=255 {
            let mut seen = false;
            let result = state.record_status(status, address, |_, _| seen = true);
            assert_eq!(result, if status == 0x25 { SUCCESS } else { REJECTED });
            assert_eq!(seen, status != 0x25);
            assert!(state.affected.is_empty());
        }
    }
}

#[test]
fn preparation_checks_a_dword_and_preserves_the_remaining_record() {
    let mut exchange = Exchange::new();
    let state = &mut exchange.outcome;
    let user = [0x80; 20];
    let mut record = std::array::from_fn(|i| i as u8);
    for word in [0_u64, 1, 2, 4, 0x10003, u64::MAX] {
        record[..8].copy_from_slice(&word.to_le_bytes());
        let result = state.record_preparation(record, Some(user), |_, _| panic!());
        assert_eq!(result, Ok(record));
    }
    assert!(!state.flagged);
    record[..8].copy_from_slice(&0xffff_ffff_0000_0003_u64.to_le_bytes());
    let result = state.record_preparation(record, Some(user), |before, code| {
        assert_eq!(code, 4);
        assert!(before.flagged && before.affected.is_empty());
    });
    assert_eq!(result, Err(REJECTED));
    assert!(state.affected.contains(&user));
}

#[test]
fn operation_distinguishes_inner_errors_from_the_reserved_tag() {
    let mut exchange = Exchange::new();
    let state = &mut exchange.outcome;
    let user = [0x42; 20];
    let mut record = [0xff; 112];
    for tag in [0, 0xa3, REJECTED, SUCCESS, 0x1a4, u16::MAX] {
        record[..2].copy_from_slice(&tag.to_le_bytes());
        let result = state.record_operation(record, Some(user), |_, _| panic!());
        assert_eq!(result, Ok(record));
    }
    assert!(!state.flagged && state.affected.is_empty());
    record[..2].copy_from_slice(&0x1a3_u16.to_le_bytes());
    for address in [None, Some([0; 20]), Some(user), Some(user)] {
        let initial = state.affected.clone();
        let result = state.record_operation(record, address, |before, code| {
            assert_eq!(code, 4);
            assert!(before.flagged);
            assert_eq!(before.affected, initial);
        });
        assert_eq!(result, Err(REJECTED));
    }
    assert_eq!(state.affected.iter().copied().collect::<Vec<_>>(), [user]);
}
