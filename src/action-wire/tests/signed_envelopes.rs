//! Full envelopes and recovery calls captured from #115's instruction model.
use action_wire::{
    eip712::ChainSelector,
    error_display::ACTION_SUCCESS_TAG,
    recover::{self, Secp256k1},
    user::{ContainerMode, DataMode, SignedAction, SignedActionError},
};
use std::cell::RefCell;

const SINGLE: &str =
    include_str!("../../../research/work-items/RE-005-node115-signed-envelope/envelopes.tsv");
const BATCH: &str =
    include_str!("../../../research/work-items/RE-005-node115-signed-envelope/batches.tsv");

fn bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Debug, PartialEq)]
struct Call {
    r: [u8; 32],
    s: [u8; 32],
    id: u8,
    digest: [u8; 32],
}

struct Capture {
    calls: RefCell<Vec<Call>>,
    fail: Option<[u8; 32]>,
}

impl Secp256k1 for Capture {
    fn recover(&self, r: &[u8; 32], s: &[u8; 32], id: u8, digest: &[u8; 32]) -> Option<[u8; 64]> {
        let mut calls = self.calls.borrow_mut();
        calls.push(Call {
            r: *r,
            s: *s,
            id,
            digest: *digest,
        });
        (Some(*digest) != self.fail).then_some([calls.len() as u8; 64])
    }
}

fn check_recovery(actions: &[SignedAction<'_>], status: &str, digest: &str, fail: Option<usize>) {
    let tags: Vec<_> = status
        .split(',')
        .filter(|v| !v.is_empty())
        .map(|s| u16::from_str_radix(&s[2..], 16).unwrap())
        .collect();
    let hashes: Vec<Option<[u8; 32]>> = digest
        .split(',')
        .filter(|v| !v.is_empty())
        .map(|s| (s != "-").then(|| bytes(s).try_into().unwrap()))
        .collect();
    assert_eq!(tags.len(), actions.len());
    assert_eq!(hashes.len(), actions.len());
    let curve = Capture {
        calls: RefCell::new(Vec::new()),
        fail: fail.and_then(|i| hashes.get(i).copied().flatten()),
    };
    let outputs = SignedAction::recover_named_batch(actions, ChainSelector::Mainnet, &curve);
    assert_eq!(outputs.len(), actions.len());
    let mut expected = Vec::new();
    for (i, result) in outputs.into_iter().enumerate() {
        if let Some(hash) = hashes[i] {
            let sig = &actions[i].signature;
            expected.push(Call {
                r: std::array::from_fn(|j| sig[31 - j]),
                s: std::array::from_fn(|j| sig[63 - j]),
                id: recover::recovery_id(sig[64]).unwrap(),
                digest: hash,
            });
        }
        match result {
            Ok(addr) => {
                assert_eq!(tags[i], ACTION_SUCCESS_TAG);
                assert_eq!(
                    addr,
                    action_wire::keccak256(&[expected.len() as u8; 64])[12..]
                );
            }
            Err(SignedActionError::Signing(e)) => assert_eq!(tags[i], e.tag()),
            Err(SignedActionError::UnsupportedBody) => panic!("unparsed entry {i}"),
        }
    }
    assert_eq!(*curve.calls.borrow(), expected);
}

#[test]
fn both_serializers_cover_every_index_and_the_recovery_loop() {
    let mut seen = std::collections::BTreeSet::new();
    let mut clean = [[false; 4]; 92];
    let mut prefixes = 0;
    let mut named = 0;
    for line in SINGLE.lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        let index: usize = row[0].parse().unwrap();
        let opts: u8 = row[1].parse().unwrap();
        let flags: usize = row[2].parse().unwrap();
        let mode = if flags & 1 != 0 {
            ContainerMode::Map
        } else {
            ContainerMode::Array
        };
        assert!(seen.insert((index, opts, flags)));
        if opts == 0 {
            clean[index][flags] = true;
        }
        let body = bytes(row[5]);
        let wire = bytes(row[6]);
        let action = SignedAction {
            signature: bytes(row[4]).try_into().unwrap(),
            vault_address: (opts & 1 != 0).then_some([3; 20]),
            action: &body,
            is_frontend: opts & 2 != 0,
            nonce: 0x0123456789abcdef,
            expires_after: (opts & 4 != 0).then(|| row[3].parse().unwrap()),
        };
        let decoded = SignedAction::decode(&wire)
            .unwrap_or_else(|| panic!("index={index} opts={opts} mode={flags}"));
        assert_eq!(decoded, action);
        assert_eq!(decoded.action_variant(mode).unwrap().index, index);
        assert_eq!(action.encode(mode).unwrap(), wire);
        let data = if flags & 2 != 0 {
            DataMode::Hex
        } else {
            DataMode::Binary
        };
        let map = decoded
            .signing_body(data, &mut vec![0; body.len()])
            .unwrap_or_else(|| panic!("signing body {index} opts={opts} flags={flags}"));
        if flags == 1 {
            assert_eq!(map, body);
        }
        let normalized = SignedAction {
            action: &map,
            ..decoded
        };
        check_recovery(&[normalized], row[7], row[8], None);
        if flags == 1 {
            check_recovery(&[decoded], row[7], row[8], None);
            named += 1;
        }
        for cut in 0..wire.len() {
            assert!(SignedAction::decode(&wire[..cut]).is_none());
            prefixes += 1;
        }
        let mut corrupt = wire;
        corrupt[0] -= 1;
        assert!(SignedAction::decode(&corrupt).is_none());
        corrupt[0] += 1;
        corrupt.push(0);
        assert!(SignedAction::decode(&corrupt).is_none());
    }
    assert_eq!(seen.len(), 511);
    assert_eq!(named, 214);
    assert_eq!(prefixes, 107_616);
    assert!(clean.iter().flatten().all(|&x| x));
}

#[test]
fn arrays_preserve_order_and_recovery_continues_after_errors() {
    let mut seen = std::collections::BTreeSet::new();
    for line in BATCH.lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        let count: usize = row[0].parse().unwrap();
        let mode = if row[1] == "1" {
            ContainerMode::Map
        } else {
            ContainerMode::Array
        };
        assert!(seen.insert((count, row[1])));
        let mut wire = bytes(row[4]);
        let decoded = SignedAction::decode_batch(&wire).unwrap();
        assert_eq!(decoded.len(), count);
        assert_eq!(SignedAction::encode_batch(&decoded, mode).unwrap(), wire);
        if mode == ContainerMode::Map {
            check_recovery(&decoded, row[2], row[3], Some(3));
        }
        assert!(SignedAction::decode_batch(&wire[..wire.len() - 1]).is_none());
        wire.push(0);
        assert!(SignedAction::decode_batch(&wire).is_none());
    }
    assert_eq!(seen.len(), 16);
}

#[test]
fn malformed_envelopes_reject_ambiguous_and_noncanonical_fields() {
    let signed = SignedAction {
        action: b"\x81\xa4type\xa4noop",
        signature: [0; 65],
        vault_address: Some([0; 20]),
        nonce: 0,
        expires_after: Some(0),
        is_frontend: true,
    };
    let wire = signed.encode(ContainerMode::Map).unwrap();
    let array = signed.encode(ContainerMode::Array).unwrap();
    for key in [
        "signature",
        "vaultAddress",
        "action",
        "type",
        "isFrontend",
        "nonce",
        "expiresAfter",
    ] {
        let start = wire
            .windows(key.len())
            .position(|b| b == key.as_bytes())
            .unwrap();
        let mut bad = wire.clone();
        bad[start] = b'?';
        assert!(SignedAction::decode(&bad).is_none(), "{key}");
    }
    for encoded in [&wire, &array] {
        assert_eq!(SignedAction::decode(encoded), Some(signed));
        let mut invalid = encoded.clone();
        let frontend = invalid.iter().position(|&b| b == 0xc3).unwrap();
        invalid[frontend] = 0xc2;
        assert!(SignedAction::decode(&invalid).is_none());
        let mut nonminimal = encoded.clone();
        nonminimal.insert(encoded.len() - 1, 0xcc);
        assert!(SignedAction::decode(&nonminimal).is_none());
        let mut overflow = encoded.clone();
        let v = overflow.windows(5).rposition(|b| b == b"\xa30x0\x00");
        let pos = v
            .map(|i| i + 4)
            .unwrap_or_else(|| overflow.windows(3).position(|b| b == b"\xa1v\x00").unwrap() + 2);
        overflow.splice(pos..=pos, [0xcd, 1, 0]);
        assert!(SignedAction::decode(&overflow).is_none());
    }
    for input in [
        b"\xdd\xff\xff\xff\xff".as_slice(),
        b"\xdc\x00\x00",
        b"\x90\x00",
        b"\x91\x80",
    ] {
        assert!(SignedAction::decode_batch(input).is_none());
    }
    let mixed = [&[0x92][..], wire.as_slice(), array.as_slice()].concat();
    assert!(SignedAction::decode_batch(&mixed).is_none());
}

#[test]
fn evm_raw_transaction_signs_a_binary_map_for_every_wire_representation() {
    use action_wire::{
        user::{EvmRawTx, NamedAction},
        ActionContext,
    };
    let context = ActionContext {
        chain: ChainSelector::Mainnet,
        nonce: 0x0123456789abcdef,
        vault_address: None,
        expires_after: None,
    };
    let mut seen = std::collections::BTreeSet::new();
    for line in include_str!("../../../research/work-items/RE-005-node115-signed-envelope/evm.tsv")
        .lines()
        .skip(1)
    {
        let row: Vec<_> = line.split('\t').collect();
        let len: usize = row[0].parse().unwrap();
        let flags: u8 = row[1].parse().unwrap();
        assert!(seen.insert((len, flags)));
        let input: Vec<_> = (0..len).map(|i| (i * 13 + 7) as u8).collect();
        let mode = if flags & 1 != 0 {
            ContainerMode::Map
        } else {
            ContainerMode::Array
        };
        let data = if flags & 2 != 0 {
            DataMode::Hex
        } else {
            DataMode::Binary
        };
        let value = EvmRawTx { data: &input };
        let wire = value.encode(mode, data).unwrap();
        assert_eq!(wire.len(), row[2].parse::<usize>().unwrap());
        assert_eq!(action_wire::keccak256(&wire).as_slice(), bytes(row[3]));
        let mut scratch = vec![0; len];
        let restored = match data {
            DataMode::Binary => EvmRawTx::decode_binary(&wire),
            DataMode::Hex => EvmRawTx::decode_hex(&wire, &mut scratch),
        }
        .unwrap();
        assert_eq!(restored, value);
        assert_eq!(NamedAction::parse(&wire).is_some(), flags == 1);
        let body = restored
            .encode(ContainerMode::Map, DataMode::Binary)
            .unwrap();
        let digest = NamedAction::parse(&body)
            .unwrap()
            .signing_digest(&context, None)
            .unwrap();
        assert_eq!(digest.as_slice(), bytes(row[4]));
    }
    assert_eq!(seen.len(), 48);
}

#[test]
fn evm_human_form_cannot_enter_named_recovery_even_in_a_multisig() {
    use action_wire::user::{EvmRawTx, MultiSigEnvelope, MultiSigPayload, NamedAction};
    let body = EvmRawTx {
        data: &[0, 0xff, 0x80],
    };
    let hex = body.encode(ContainerMode::Map, DataMode::Hex).unwrap();
    let bin = body.encode(ContainerMode::Map, DataMode::Binary).unwrap();
    assert!(EvmRawTx::decode_hex(&hex, &mut [0; 2]).is_none());
    assert!(EvmRawTx::decode_binary(&hex).is_none());
    assert!(EvmRawTx::decode_hex(&bin, &mut [0; 3]).is_none());
    let curve = Capture {
        calls: RefCell::new(Vec::new()),
        fail: None,
    };
    let signed = SignedAction {
        action: &hex,
        signature: [0; 65],
        nonce: 42,
        vault_address: None,
        expires_after: None,
        is_frontend: false,
    };
    assert_eq!(
        signed.recover_named_signer(ChainSelector::Mainnet, &curve),
        Err(SignedActionError::UnsupportedBody)
    );
    assert!(curve.calls.borrow().is_empty());
    assert_eq!(signed.signing_body(DataMode::Binary, &mut []), None);
    assert_eq!(signed.signing_body(DataMode::Hex, &mut [0; 2]), None);
    assert_eq!(
        signed.signing_body(DataMode::Hex, &mut [0; 3]).unwrap(),
        bin
    );
    for (child, expected) in [(&hex, false), (&bin, true)] {
        let outer = MultiSigEnvelope {
            signature_chain_id_le: [0; 32],
            signatures: &[],
            payload: MultiSigPayload {
                payload_multi_sig_user: [0; 20],
                outer_signer: [1; 20],
            },
            msgpack_action: child,
        }
        .encode()
        .unwrap();
        assert_eq!(NamedAction::parse(&outer).is_some(), expected);
    }
}
