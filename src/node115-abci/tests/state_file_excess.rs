//! Length checking after the last field of the #115 MessagePack state records.
//! RE-012-i11358-pair23-B-state-array-excess. Values stand in for framed
//! children, without asserting that the target accepts them as typed state.

use node115_abci::state::state_file::{StateFileError, Unexpected, read_state_file};

fn arrays(counts: [u32; 3]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for count in counts {
        match count {
            0..=15 => bytes.push(0x90 | count as u8),
            16..=65535 => {
                bytes.push(0xdc);
                bytes.extend((count as u16).to_be_bytes());
            }
            _ => {
                bytes.push(0xdd);
                bytes.extend(count.to_be_bytes());
            }
        }
    }
    // The known fields only, including the final Locus and Exchange msc.
    bytes.extend(0..16);
    bytes.extend(1..59);
    bytes
}

fn mismatch(bytes: &[u8], consumed: u32) {
    let err = read_state_file(bytes).unwrap_err();
    // The discriminant is a byte at +0 and the u32 payload starts at +4.
    // Bytes in between are padding in the target.
    let StateFileError::Decoder {
        words,
        message: None,
    } = err
    else {
        panic!("unexpected error {err:?}");
    };
    assert_eq!(words[0] as u8, 4);
    assert_eq!(words[0] >> 32, u64::from(consumed));
}

#[test]
fn excess_reports_consumed_fields_without_reading_another_marker() {
    let arity = [1, 59, 16];
    for level in 0..3 {
        for declared in [arity[level] + 1, u16::MAX as u32, 65536, u32::MAX] {
            let mut counts = arity;
            counts[level] = declared;
            let mut bytes = arrays(counts);
            if level == 2 {
                bytes.truncate(bytes.len() - 58);
            }
            mismatch(&bytes, arity[level]);
            bytes.push(0xc1); // reserved and invalid even as an ignored value
            mismatch(&bytes, arity[level]);
        }
    }
}

#[test]
fn child_errors_precede_the_outer_length_check() {
    for (bytes, expected) in [
        (&[0x92, 0xc0][..], "struct Exchange"),
        (&[0x92, 0xdc, 0, 60, 0xc0][..], "struct Locus"),
    ] {
        assert_eq!(
            read_state_file(bytes),
            Err(StateFileError::InvalidType {
                expected,
                unexpected: Unexpected::Unit,
            })
        );
    }
    mismatch(&arrays([2, 60, 17]), 16);
    mismatch(&arrays([2, 60, 16]), 59);
    // A header alone cannot give the post-visitor length error.
    for bytes in [
        &[0x92][..],
        &[0x91, 0xdc, 0, 60][..],
        &[0x91, 0xdc, 0, 59, 0xdc, 0, 17][..],
    ] {
        let err = read_state_file(bytes).unwrap_err();
        assert!(matches!(err, StateFileError::Decoder { words, .. } if words[0] as u8 == 0));
    }
}

#[test]
fn bytes_outside_an_exact_root_are_not_excess_array_elements() {
    let mut bytes = arrays([1, 59, 16]);
    assert_eq!(read_state_file(&bytes).unwrap().trailing, 0);
    bytes.push(0xc1);
    assert_eq!(read_state_file(&bytes).unwrap().trailing, 1);
}
