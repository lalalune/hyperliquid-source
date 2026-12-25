//! #115 0x17b82e0 -> 0x18c10c0 -> 0x340a0e0. Synthetic archive rows only.
#[path = "support/admission.rs"]
mod fixture;

use node115_archive_block::wire::ArchiveRow;
use rmp_serde::decode::Error;

fn row_with(tag: &[u8]) -> Vec<u8> {
    let mut bytes = fixture::empty_archive(1);
    assert_eq!(&bytes[..10], b"\x95\x81\xa7Reth115");
    bytes.splice(2..10, tag.iter().copied());
    bytes
}

#[test]
fn unsigned_zero_index_is_the_reth115_variant() {
    let row = ArchiveRow::decode(&fixture::empty_archive(1)).unwrap();
    let named = row.encode_named().unwrap();
    for mut tag in [
        vec![0],
        vec![0xcc, 0],
        vec![0xcd, 0, 0],
        vec![0xce, 0, 0, 0, 0],
        vec![0xcf, 0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        let bytes = row_with(&tag);
        let decoded = ArchiveRow::decode(&bytes).unwrap();
        assert_eq!(decoded, row);
        assert_eq!(decoded.encode_named().unwrap(), named);
        for n in 0..=tag.len() {
            assert!(ArchiveRow::decode(&bytes[..2 + n]).is_err());
        }
        *tag.last_mut().unwrap() = 1;
        assert!(matches!(
            ArchiveRow::decode(&row_with(&tag)),
            Err(Error::Syntax(s)) if s.contains("invalid value") && s.contains("variant index 0 <= i < 1")
        ));
    }
}

#[test]
fn signed_zero_is_not_an_unsigned_index() {
    for width in 0..4 {
        let mut tag = vec![0xd0 + width];
        tag.extend(vec![0; 1 << width]);
        assert!(matches!(
            ArchiveRow::decode(&row_with(&tag)),
            Err(Error::Syntax(s)) if s.contains("invalid type") && s.contains("variant identifier")
        ));
    }
}

#[test]
fn recognized_identifiers_still_require_one_payload() {
    for tag in [&[0][..], b"\xa7Reth115", b"\xc4\x07Reth115"] {
        let mut bytes = row_with(tag);
        bytes.remove(1);
        assert!(matches!(
            ArchiveRow::decode(&bytes),
            Err(Error::Syntax(s)) if s.contains("unit variant") && s.contains("newtype variant")
        ));
        for (marker, count) in [(0x80, 0), (0x82, 2)] {
            let mut bytes = row_with(tag);
            bytes[1] = marker;
            assert!(matches!(
                ArchiveRow::decode(&bytes),
                Err(Error::LengthMismatch(n)) if n == count
            ));
        }
    }
}

#[test]
fn binary_fields_consume_unsigned_elements_instead_of_nested_messages() {
    let source = fixture::empty_archive(1);
    let row = ArchiveRow::decode(&source).unwrap();
    assert_eq!(&source[source.len() - 4..], &[0x90, 0x90, 0x80, 0xc0]);
    for (n, expected) in [
        (4, "ReceiptWire"),
        (3, "SystemTxWire"),
        (2, "tuple of size 2"),
    ] {
        let at = source.len() - n;
        for (marker, width) in [(0xc4, 1), (0xc5, 2), (0xc6, 4)] {
            let mut empty = vec![marker];
            empty.extend(vec![0; width]);
            let mut bytes = source.clone();
            bytes.splice(at..=at, empty);
            assert_eq!(ArchiveRow::decode(&bytes).unwrap(), row);
            bytes[at + width] = 1;
            bytes.insert(at + width + 1, 0);
            for value in 0..=255 {
                bytes[at + width + 1] = value;
                assert!(matches!(
                    ArchiveRow::decode(&bytes),
                    Err(Error::Syntax(s)) if s.contains("integer") && s.contains(expected)
                ));
            }
        }
    }
}
