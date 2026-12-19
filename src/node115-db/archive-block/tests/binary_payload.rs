//! Node #115 0x196958f -> 0x183e710 -> 0x22ebab0, RE-009-i3910-archive-bin.
use node115_archive_block::EvmArchiveBlock;
use rmp_serde::decode::Error;

// Only the envelope and the first enum visitor matter on this path.
type Row = EvmArchiveBlock<u64, u8, u8, Vec<u8>, [u8; 20]>;

fn bin(marker: u8, bytes: &[u8]) -> Vec<u8> {
    let width = 1 << (marker - 0xc4);
    let mut encoded = vec![marker];
    encoded.extend_from_slice(&(bytes.len() as u32).to_be_bytes()[4 - width..]);
    encoded.extend_from_slice(bytes);
    encoded
}

#[test]
fn binary_payload_is_a_sequence_of_unsigned_bytes() {
    let array = b"\x95\x81\xa7Reth115\x01\x90\x90\x90\xc0";
    assert!(Row::decode(array).is_ok());
    for marker in 0xc4..=0xc6 {
        assert!(
            matches!(Row::decode(&bin(marker, &[])), Err(Error::Syntax(s))
            if s.contains("invalid length 0") && s.contains("EvmArchiveBlock"))
        );
        for first in 0..=u8::MAX {
            for bytes in [&[first][..], &[first, 0x90, 0x90, 0x90, 0xc0]] {
                let error = Row::decode(&bin(marker, bytes)).unwrap_err();
                assert!(
                    matches!(&error, Error::Syntax(s)
                    if s.contains(&format!("integer `{first}`"))),
                    "{error:?}"
                );
            }
        }
        let wrapped = bin(marker, array);
        assert!(matches!(Row::decode(&wrapped), Err(Error::Syntax(_))));
        assert!(matches!(
            Row::decode(&wrapped[..wrapped.len() - 1]),
            Err(Error::InvalidDataRead(_))
        ));
    }
}
