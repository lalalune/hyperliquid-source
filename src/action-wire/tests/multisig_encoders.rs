//! Compare the public multisig encoders with all three #115 MessagePack paths.
use action_wire::user::{ContainerMode, DecodedMultiSig, MultiSigEnvelope, MultiSigPayload};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-005-i3912-multisig-rmp-link/wrappers.tsv");

fn bytes(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn wrapper_and_signing_field_boundaries() {
    let mut seen = std::collections::BTreeSet::new();
    for line in VECTORS.lines().skip(1) {
        let [named, count, full, bare]: [&str; 4] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let mode = match named {
            "1" => ContainerMode::Map,
            "0" => ContainerMode::Array,
            _ => unreachable!(),
        };
        let count: u8 = count.parse().unwrap();
        assert!([0, 1, 2, 15, 16].contains(&count) && seen.insert((named, count)));
        let full = bytes(full);
        let bare = bytes(bare);
        let value = DecodedMultiSig {
            signature_chain_id_le: std::array::from_fn(|i| i as u8),
            signatures: (0..count)
                .map(|i| {
                    let mut record = std::array::from_fn(|j| j as u8);
                    record[64] = 127 + i;
                    record
                })
                .collect(),
            payload: MultiSigPayload {
                payload_multi_sig_user: std::array::from_fn(|i| i as u8),
                outer_signer: std::array::from_fn(|i| 20 + i as u8),
            },
            action: b"\x81\xa4type\xa4noop",
        };
        assert_eq!(value.encode(mode).unwrap(), full);
        assert_eq!(DecodedMultiSig::decode(&full).unwrap(), value);
        assert!(DecodedMultiSig::decode(&full[..full.len() - 1]).is_none());
        if mode == ContainerMode::Map {
            let wrapper = MultiSigEnvelope {
                signature_chain_id_le: value.signature_chain_id_le,
                signatures: &value.signatures,
                payload: value.payload,
                msgpack_action: value.action,
            };
            assert_eq!(wrapper.encode().unwrap(), full);
            assert_eq!(wrapper.encode_signable().unwrap(), bare);
        } else {
            assert_eq!(&full[..10], b"\x94\xa8multiSig");
            assert_eq!(bare[0], 0x93);
            assert_eq!(&full[10..], &bare[1..]);
        }
    }
    assert_eq!(seen.len(), 10);
}
