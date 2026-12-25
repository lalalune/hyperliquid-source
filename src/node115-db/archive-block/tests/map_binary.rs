//! #115 0x19698d0 and 0x196a5e8 forward the binary mode to both map readers.
#[path = "support/admission.rs"]
mod fixture;

use alloy_primitives::Address;
use node115_archive_block::wire::{ArchiveRow, ReadPrecompileCalls};
use serde::Deserialize;

fn outer(marker: u8, inner: &[u8]) -> Vec<u8> {
    let mut data = vec![marker];
    if marker == 0x91 {
        data.push(0x92);
    }
    data.extend([0xc4, 20]);
    data.extend([0; 20]);
    data.extend(inner);
    data
}

#[test]
fn empty_binary_means_no_pairs_in_compact_and_named_archive_rows() {
    let source = fixture::empty_archive(1);
    let row = ArchiveRow::decode(&source).unwrap();
    let named = row.encode_named().unwrap();
    let key = b"read_precompile_calls";
    let field = named.windows(key.len()).position(|s| s == key).unwrap() + key.len();
    assert_eq!((source[source.len() - 2], named[field]), (0x80, 0x90));
    for empty in [&[0xc4, 0][..], &[0xc5, 0, 0], &[0xc6, 0, 0, 0, 0]] {
        for (initial, index) in [(&source, source.len() - 2), (&named, field)] {
            let mut bytes = initial.clone();
            bytes.splice(index..=index, empty.iter().copied());
            let decoded = ArchiveRow::decode(&bytes).unwrap();
            assert_eq!(decoded, row);
            assert_eq!(decoded.encode_named().unwrap(), named);
        }
        for marker in [0x81, 0x91] {
            let calls: ReadPrecompileCalls = rmp_serde::from_slice(&outer(marker, empty)).unwrap();
            assert!(calls.0.get(&Address::ZERO).unwrap().0.is_empty());
            assert_eq!(
                rmp_serde::to_vec_named(&calls).unwrap(),
                outer(0x91, &[0x90])
            );
        }
    }
}

#[test]
fn binary_elements_are_single_bytes_and_cannot_supply_a_pair() {
    for prefix in [&[0xc4, 1][..], &[0xc5, 0, 1], &[0xc6, 0, 0, 0, 1]] {
        for n in 0..=prefix.len() {
            assert!(rmp_serde::from_slice::<ReadPrecompileCalls>(&prefix[..n]).is_err());
        }
        let mut bytes = prefix.to_vec();
        for byte in 0..=255 {
            bytes.push(byte);
            assert!(rmp_serde::from_slice::<ReadPrecompileCalls>(&bytes).is_err());
            for marker in [0x81, 0x91] {
                assert!(
                    rmp_serde::from_slice::<ReadPrecompileCalls>(&outer(marker, &bytes)).is_err()
                );
            }
            bytes.pop();
        }
    }
}

#[test]
fn readable_mode_and_scalar_rejections_report_the_target_description() {
    let mut de = rmp_serde::Deserializer::from_read_ref(&[0xc4, 0]).with_human_readable();
    let error = ReadPrecompileCalls::deserialize(&mut de).unwrap_err();
    let expected = "a map or a sequence of tuples";
    assert!(error.to_string().contains(expected));
    for invalid in [vec![0], outer(0x81, &[0]), outer(0x91, &[0])] {
        let error = rmp_serde::from_slice::<ReadPrecompileCalls>(&invalid).unwrap_err();
        assert!(error.to_string().contains(expected));
    }
}
