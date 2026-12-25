// SPDX-License-Identifier: MIT
use super::*;

// The two words tell the local test double whether to return an error and
// how many inert zeroes to emit. No nested transaction is constructed.
fn fixture(len: usize) -> MultiSigAction {
    MultiSigAction {
        signatures: UnvalidatedCollection(Vec::new()),
        payload: MultiSigPayload {
            action: Box::new(Action([1, len as u64, 0, 0])),
            multi_sig_user: User(Address(H160([0x11; 20]))),
            outer_signer: Address(H160([0x22; 20])),
        },
        signature_chain_id: U256::from(42),
    }
}

// Independent MessagePack bytes. The two address strings are deliberately
// distinct and nonzero, to catch a field swap or a leaked staging default.
fn expected(entries: &[u8], header: &[u8], n: usize) -> Vec<u8> {
    let mut bytes = vec![2, 0x95, 0xa4];
    bytes.extend(b"0x2a");
    bytes.extend([0xd9, 42]);
    bytes.extend(b"0x1111111111111111111111111111111111111111");
    bytes.extend(entries);
    bytes.extend([0xd9, 42]);
    bytes.extend(b"0x2222222222222222222222222222222222222222");
    bytes.extend(header);
    bytes.resize(bytes.len() + n, 0);
    bytes
}

#[test]
fn compact_five_fields_and_binary_boundaries() {
    for (n, head) in [
        (0, &[0xc4, 0][..]),
        (255, &[0xc4, 255]),
        (256, &[0xc5, 1, 0]),
        (65535, &[0xc5, 255, 255]),
        (65536, &[0xc6, 0, 1, 0, 0]),
    ] {
        let data = fixture(n);
        let got = multi_sig_hash_bytes(&data).ok().unwrap();
        assert_eq!(got, expected(&[0x90], head, n));
    }
}

#[test]
fn synthetic_records_are_cloned_and_ordered() {
    // Empty scalars and tag 255 are arbitrary field probes.
    let mut data = fixture(1);
    for i in 0..16 {
        data.signatures.0.push(Signature {
            r: U256::zero(),
            s: U256::from(i),
            v: 255,
        });
    }
    let mut entries = vec![0xdc, 0, 16];
    for i in b"0123456789abcdef" {
        entries.extend([
            0x93, 0xa3, b'0', b'x', b'0', 0xa3, b'0', b'x', *i, 0xcc, 255,
        ]);
    }
    assert_eq!(
        multi_sig_hash_bytes(&data).ok().unwrap(),
        expected(&entries, &[0xc4, 1], 1)
    );
    assert_eq!(data.signatures.0.len(), 16);
    assert_eq!(data.signatures.0[15].s, U256::from(15));
}

#[test]
fn nested_double_error_returns_before_encoding() {
    let mut data = fixture(0);
    data.payload.action.0[0] = 0;
    assert!(matches!(multi_sig_hash_bytes(&data), Err(Error::E2)));
}

#[test]
fn layouts_used_by_the_writer() {
    use std::mem::{align_of, offset_of, size_of};
    assert_eq!((size_of::<Error>(), align_of::<Error>()), (112, 16));
    assert_eq!(size_of::<Signature>(), 72);
    assert_eq!(offset_of!(MultiSigAction, payload), 24);
    assert_eq!(offset_of!(MultiSigPayload, multi_sig_user), 8);
    assert_eq!(offset_of!(MultiSigPayload, outer_signer), 28);
    assert_eq!(offset_of!(MultiSigAction, signature_chain_id), 72);
}
