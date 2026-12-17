#[path = "../src/preflight.rs"] mod preflight;
use preflight::{validate_preflight as check, PreflightError::*};
use std::cell::Cell;

#[test]
fn optional_length_and_unsigned_boundaries() {
    for n in [0, 1, 2, 49, 50, 51, 52, u32::MAX as u64, i64::MAX as u64, 1<<63, u64::MAX-49, u64::MAX] {
        // Independent oracle: the original LEA/CMP/SETB sequence.
        let rejects = n.wrapping_sub(51) < u64::MAX - 49;
        for present in [false, true] {
            let calls = Cell::new(0);
            let got = check(present.then_some(n), 100_000, || {calls.set(calls.get()+1); 0x68});
            assert_eq!(got, if present && rejects { Err(FullNameLength) } else { Ok(()) });
            assert_eq!(calls.get(), u32::from(!(present && rejects)));
        }
    }
}
#[test]
fn fee_gate_and_precedence() {
    for fee in [0, 99_999, 100_000, 100_001, 1<<32, 1<<63, u64::MAX] {
        for length in [None, Some(0), Some(1), Some(50), Some(51)] {
            let calls = Cell::new(0);
            let got = check(length, fee, || {calls.set(calls.get()+1); 0x1a2});
            let bad_len = matches!(length, Some(0|51));
            assert_eq!(got, Err(if bad_len {FullNameLength} else if fee>100_000 {FeeShare} else {ExistingPerp}));
            assert_eq!(calls.get(), u32::from(!bad_len && fee<=100_000));
        }
    }
}
#[test]
fn exact_resolver_tag_all_u16_values() {
    for tag in 0..=u16::MAX {
        assert_eq!(check(None, 0, || tag), if tag==0x1a2 {Err(ExistingPerp)} else {Ok(())});
    }
}
#[test]
fn utf8_byte_length_and_messages() {
    let accepted = "é".repeat(25);
    let rejected = "é".repeat(26);
    assert_eq!(check(Some(accepted.len() as u64), 0, || 0x68), Ok(()));
    assert_eq!(check(Some(rejected.len() as u64), 0, || 0x68), Err(FullNameLength));
    assert_eq!(FullNameLength.message().len(), 56);
    assert_eq!(FeeShare.message().len(), 51);
    assert_eq!(ExistingPerp.message().len(), 38);
}
