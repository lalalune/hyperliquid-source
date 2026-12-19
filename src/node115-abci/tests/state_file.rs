//! Framing reader of the #115 `abci_state` MessagePack file against the
//! named writer fixture and the matcher tables (`RE-012-i11358-state-file-framing`).

use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::{
    EXCHANGE_ALIASES, EXCHANGE_FIELDS, LOCUS_FIELDS, Layout, StateFileError, read_state_file,
};
use node115_chain_name_codec::ChainName;

/// Writer output with one positive fixint per child: its capture pointer index.
const FIXTURE: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-closure/named-checkpoint/index-values.rmp"
);

fn fixstr(out: &mut Vec<u8>, text: &str) {
    assert!(text.len() < 32);
    out.push(0xa0 | text.len() as u8);
    out.extend_from_slice(text.as_bytes());
}

/// Named writer output with the given child encoder.
fn written(mut child: impl FnMut(CheckpointField, &mut Vec<u8>)) -> Vec<u8> {
    encode_named_checkpoint(|field, out| {
        child(field, out);
        Ok::<(), ()>(())
    })
    .unwrap()
}

#[test]
fn reader_names_match_writer_order() {
    let mut keys = Vec::new();
    written(|field, _| {
        keys.push(match field {
            CheckpointField::Locus { index, key } => ("locus", index, key),
            CheckpointField::Exchange { slot, key } => ("exchange", slot, key),
        })
    });
    let locus: Vec<_> = keys
        .iter()
        .filter(|k| k.0 == "locus")
        .map(|k| (k.1, k.2))
        .collect();
    let exchange: Vec<_> = keys
        .iter()
        .filter(|k| k.0 == "exchange")
        .map(|k| (k.1, k.2))
        .collect();
    assert_eq!(
        locus,
        LOCUS_FIELDS.iter().copied().enumerate().collect::<Vec<_>>()
    );
    assert_eq!(
        exchange,
        EXCHANGE_FIELDS
            .iter()
            .copied()
            .enumerate()
            .skip(1)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        EXCHANGE_FIELDS[EXCHANGE_ALIASES[0].1],
        "default_hip3_limits"
    );
    assert_eq!(EXCHANGE_FIELDS[EXCHANGE_ALIASES[1].1], "hip3_no_cross");
}

#[test]
fn fixture_splits_into_every_child_and_ignores_aux() {
    let state = read_state_file(FIXTURE).unwrap();
    assert_eq!(
        (state.exchange.layout, state.locus.layout),
        (Layout::Map, Layout::Map)
    );
    for (index, value) in state.locus.fields.iter().enumerate() {
        assert_eq!(*value, Some(&[index as u8][..]), "locus {index}");
    }
    for slot in 1..59 {
        assert_eq!(
            state.exchange.fields[slot],
            Some(&[(slot + 15) as u8][..]),
            "slot {slot}"
        );
    }
    // Locus value spans the whole 17-key map, aux included.
    let locus = state.exchange.fields[0].unwrap();
    assert_eq!(&locus[..3], &[0xde, 0, 17]);
    assert!(locus.ends_with(b"\xa3aux\x90"));
    assert_eq!(state.locus.ignored, vec![&b"aux"[..]]);
    assert!(state.exchange.ignored.is_empty());
    assert!(state.missing().is_empty());
    assert_eq!(state.trailing, 0);
    assert_eq!(state.chain(), None);
}

#[test]
fn chain_and_values_of_any_shape_are_framed() {
    for chain in [
        ChainName::Local,
        ChainName::Sandbox,
        ChainName::Testnet,
        ChainName::Mainnet,
    ] {
        let bytes = written(|field, out| match field {
            CheckpointField::Locus { index: 5, .. } => chain.append_msgpack_fixstr(out),
            // A nested map, an array of strings and an extension value.
            CheckpointField::Exchange { slot: 1, .. } => {
                out.extend_from_slice(&[0x81, 0xa1, b'k', 0x92, 0xa1, b'a', 0xc3])
            }
            CheckpointField::Exchange { slot: 2, .. } => out.extend_from_slice(&[0xd4, 7, 9]),
            _ => out.push(0xc0),
        });
        let state = read_state_file(&bytes).unwrap();
        assert_eq!(state.chain(), Some(chain));
        assert_eq!(
            state.exchange.fields[1],
            Some(&[0x81, 0xa1, b'k', 0x92, 0xa1, b'a', 0xc3][..])
        );
        assert_eq!(state.exchange.fields[2], Some(&[0xd4, 7, 9][..]));
    }
}

/// Root `{"exchange": {pairs}}` with the given Exchange pairs.
fn exchange_map(pairs: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = vec![0x81];
    fixstr(&mut out, "exchange");
    out.push(0xde);
    out.extend_from_slice(&(pairs.len() as u16).to_be_bytes());
    for (key, value) in pairs {
        fixstr(&mut out, key);
        out.extend_from_slice(value);
    }
    out
}

#[test]
fn aliases_unknown_keys_and_missing_fields() {
    let bytes = exchange_map(&[
        ("default_perp_dex_limits", &[1]),
        ("hip3_isolated_only", &[2]),
        ("not_a_field", &[0x91, 0x80]),
        ("locus", &[0x80]),
    ]);
    let state = read_state_file(&bytes).unwrap();
    assert_eq!(state.exchange.fields[42], Some(&[1][..]));
    assert_eq!(state.exchange.fields[46], Some(&[2][..]));
    assert_eq!(state.exchange.ignored, vec![&b"not_a_field"[..]]);
    assert_eq!(state.missing().len(), 56 + 16);
    assert!(!state.missing().contains(&"default_hip3_limits"));
}

#[test]
fn duplicates_are_rejected_including_through_an_alias() {
    for (a, b, field) in [
        ("pvs", "pvs", "pvs"),
        ("hip3_no_cross", "hip3_isolated_only", "hip3_no_cross"),
        ("locus", "locus", "locus"),
    ] {
        let value: &[u8] = if a == "locus" { &[0x80] } else { &[0] };
        let err = read_state_file(&exchange_map(&[(a, value), (b, value)])).unwrap_err();
        assert_eq!(
            err,
            StateFileError::Duplicate {
                record: "Exchange",
                field
            }
        );
    }
    let mut locus = vec![0x82];
    fixstr(&mut locus, "ctx");
    locus.push(0);
    fixstr(&mut locus, "ctx");
    locus.push(0);
    let err = read_state_file(&exchange_map(&[("locus", &locus)])).unwrap_err();
    assert_eq!(
        err,
        StateFileError::Duplicate {
            record: "Locus",
            field: "ctx"
        }
    );
}

#[test]
fn array_records_and_their_lengths() {
    let mut bytes = vec![0x91, 0xdc, 0, 59, 0xdc, 0, 16];
    bytes.extend(0..16u8);
    bytes.extend(1..59u8);
    let state = read_state_file(&bytes).unwrap();
    assert_eq!(
        (state.exchange.layout, state.locus.layout),
        (Layout::Array, Layout::Array)
    );
    assert_eq!(state.exchange.fields[58], Some(&[58][..]));
    assert_eq!(state.locus.fields[15], Some(&[15][..]));
    let short = [0x91, 0xdc, 0, 58];
    assert_eq!(
        read_state_file(&short).unwrap_err().to_string(),
        "invalid length 58, expected struct Exchange with 59 elements"
    );
}

#[test]
fn root_errors_come_from_the_root_visitor() {
    let missing = read_state_file(&[0x81, 0xa1, b'x', 0]).unwrap_err();
    assert_eq!(missing.to_string(), "missing field `exchange`");
    let text = read_state_file(&[0xa1, b'x']).unwrap_err();
    assert_eq!(
        text.to_string(),
        "invalid type: string \"x\", expected struct AbciStateDe"
    );
    assert_eq!(
        read_state_file(&[0x05]).unwrap_err(),
        StateFileError::NotAState
    );
    // Root key 0 selects Exchange, like the name.
    assert!(matches!(
        read_state_file(&[0x81, 0x00, 0x90]),
        Err(StateFileError::InvalidLength { found: 0, .. })
    ));
}

#[test]
fn truncation_and_corruption_never_pass() {
    // Every proper prefix of the fixture fails.
    for len in 0..FIXTURE.len() {
        assert!(read_state_file(&FIXTURE[..len]).is_err(), "prefix {len}");
    }
    // Renaming one key byte either moves a field to the ignored set or fails.
    let mut seen_missing = 0;
    for at in 0..FIXTURE.len() {
        let mut bytes = FIXTURE.to_vec();
        bytes[at] ^= 0x01;
        match read_state_file(&bytes) {
            Ok(state) => {
                if !state.missing().is_empty() || !state.exchange.ignored.is_empty() {
                    seen_missing += 1;
                }
            }
            Err(_) => {}
        }
    }
    assert!(seen_missing > 0);
}

#[test]
fn depth_budget_is_the_decoder_budget() {
    // 32 levels in total; the root and Exchange take two.
    let nested = |levels: usize| {
        let mut value = vec![0x91; levels];
        value.push(0xc0);
        exchange_map(&[("pvs", &value)])
    };
    assert!(read_state_file(&nested(29)).is_ok());
    assert!(matches!(
        read_state_file(&nested(30)),
        Err(StateFileError::Decoder {
            words: [8, 0, 0, 0],
            ..
        })
    ));
}
