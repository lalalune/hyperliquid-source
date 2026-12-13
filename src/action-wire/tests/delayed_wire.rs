//! Native writer outputs from RE-005-node115-delayed-action-wire.
use action_wire::{
    rmp_signable::{Broadcaster, DelayedActionId, DelayedActionRecord},
    user::{ContainerMode, DataMode, NamedAction, UserSignedAction},
    variants::ACTION_VARIANTS,
};

fn bytes(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn both_writers_match_record_and_nested_action() {
    let mut seen = std::collections::BTreeSet::new();
    let mut counts = [0; 92];
    let mut present_zero = false;
    for line in
        include_str!("../../../research/work-items/RE-005-node115-delayed-action-wire/records.tsv")
            .lines()
            .skip(1)
    {
        let row: Vec<_> = line.split('\t').collect();
        let index: usize = row[0].parse().unwrap();
        let flags: u8 = row[1].parse().unwrap();
        assert!(seen.insert((index, flags)));
        counts[index] += 1;
        let mode = if flags & 1 == 0 {
            ContainerMode::Array
        } else {
            ContainerMode::Map
        };
        let data = if flags & 2 == 0 {
            DataMode::Binary
        } else {
            DataMode::Hex
        };
        let inner = bytes(row[5]);
        let raw = bytes(row[6]);
        let record = DelayedActionRecord {
            user: std::array::from_fn(|i| i as u8),
            action: &inner,
            id: DelayedActionId {
                height: row[2].parse().unwrap(),
                tx_index: row[3].parse().unwrap(),
            },
            is_frontend: flags & 4 != 0,
            expires_after: (flags & 8 != 0).then(|| row[4].parse().unwrap()),
            broadcaster: if flags & 16 == 0 {
                Broadcaster::Evm(std::array::from_fn(|i| i as u8 + 41))
            } else {
                Broadcaster::Broadcaster(std::array::from_fn(|i| i as u8 + 41))
            },
        };
        present_zero |= record.expires_after == Some(0);
        assert_eq!(record.action_variant(mode), Some(&ACTION_VARIANTS[index]));
        assert_eq!(
            record.encode(mode, data).unwrap(),
            raw,
            "encode {index}/{flags}"
        );
        let got = DelayedActionRecord::decode(&raw, data).unwrap();
        assert_eq!(got, record);
        if mode == ContainerMode::Map && data == DataMode::Binary {
            assert_eq!(
                NamedAction::parse(got.action).unwrap().variant().index,
                index
            );
        }
        if index == 75 {
            let mut scratch = [0; 5];
            let typed = match data {
                DataMode::Binary => UserSignedAction::decode_binary(got.action),
                DataMode::Hex => UserSignedAction::decode_hex(got.action, &mut scratch),
            };
            assert_eq!(typed.unwrap().action.variant().index, index);
        }
        if flags & 16 == 0 {
            let wrong = if data == DataMode::Binary {
                DataMode::Hex
            } else {
                DataMode::Binary
            };
            assert!(DelayedActionRecord::decode(&raw, wrong).is_none());
        }
        for cut in 0..raw.len() {
            assert!(DelayedActionRecord::decode(&raw[..cut], data).is_none());
        }
        let mut corrupt = raw;
        corrupt[0] -= 1;
        assert!(DelayedActionRecord::decode(&corrupt, data).is_none());
        corrupt[0] += 1;
        corrupt.push(0);
        assert!(DelayedActionRecord::decode(&corrupt, data).is_none());
    }
    assert!(present_zero);
    assert_eq!(counts[0], 32);
    assert!(counts[1..].iter().all(|&n| n == 4));
    assert_eq!(seen.len(), 396);
}

#[test]
fn malformed_action_id_and_broadcaster_are_rejected() {
    use ContainerMode::Map;
    use DataMode::Binary;
    let mut record = DelayedActionRecord {
        user: [0; 20],
        action: b"\x81\xa4type\xa4noop",
        id: DelayedActionId {
            height: 0,
            tx_index: 0,
        },
        is_frontend: false,
        expires_after: Some(0),
        broadcaster: Broadcaster::Evm([0; 32]),
    };
    let wire = record.encode(Map, Binary).unwrap();
    for key in [
        "user",
        "action",
        "type",
        "noop",
        "id",
        "height",
        "tx_index",
        "is_frontend",
        "expires_after",
        "broadcaster",
        "Evm",
    ] {
        let mut corrupted = wire.clone();
        let i = wire
            .windows(key.len())
            .position(|w| w == key.as_bytes())
            .unwrap();
        corrupted[i] = b'?';
        assert!(
            DelayedActionRecord::decode(&corrupted, Binary).is_none(),
            "{key}"
        );
    }
    let mut short = wire.clone();
    let len = wire.len();
    short[len - 33] = 31;
    short.pop();
    assert!(DelayedActionRecord::decode(&short, Binary).is_none());
    let mut nonminimal = wire.clone();
    let pos = wire.windows(6).position(|w| w == b"height").unwrap() + 6;
    nonminimal.insert(pos, 0xcc);
    assert!(DelayedActionRecord::decode(&nonminimal, Binary).is_none());
    for malformed in [
        b"".as_slice(),
        b"\x91\xa4noop",
        b"\x81\xa4type\xa4noop\xc0",
        b"\x81\xa4type\xa4NOOP",
        b"\x82\xa4type\xa4noop\xa4type\x01",
    ] {
        record.action = malformed;
        assert!(record.encode(Map, Binary).is_none());
    }
}
