use bundle::{
    action, field_adu, quorum_reached, signed_action_bundles, votes, Address, Digest, Float,
    Payload, Shared, Tx,
};
use serde::{ser::SerializeMap, Serializer};
use serde_json::Serializer as Json;
use std::sync::Arc;

#[test]
fn empty_and_shared_bundles() {
    for count in [0, 1, 3] {
        let p = Arc::new(Payload {
            signed_actions: (0..count).map(|_| Tx([7; 45])).collect(),
            broadcaster_nonce: u64::MAX,
            broadcaster: Address([0xab; 20]),
        });
        let pairs = vec![
            (Digest([0; 32]), Shared(p.clone())),
            (Digest([255; 32]), Shared(p)),
        ];
        let mut bytes = Vec::with_capacity(1);
        let mut ser = Json::new(&mut bytes);
        let mut map = ser.serialize_map(None).unwrap();
        signed_action_bundles(&mut map, "empty", &vec![]).unwrap();
        signed_action_bundles(&mut map, "signed_action_bundles", &pairs).unwrap();
        map.end().unwrap();
        let tx = format!("[{}]", ["7"; 45].join(","));
        let body = format!(
            r#"{{"signed_actions":[{}],"broadcaster":"0x{}","broadcaster_nonce":18446744073709551615}}"#,
            vec![tx; count].join(","),
            "ab".repeat(20)
        );
        assert_eq!(
            bytes,
            format!(
                r#"{{"empty":[],"signed_action_bundles":[["0x{}",{body}],["0x{}",{body}]]}}"#,
                "00".repeat(32),
                "ff".repeat(32)
            )
            .as_bytes()
        );
    }
}

#[test]
fn absent_empty_and_multilevel_votes() {
    for count in [0u16, 1, 11, 12, 256] {
        let set = (0..count)
            .rev()
            .chain(0..count)
            .map(|n| Address([n as u8; 20]))
            .collect();
        let mut bytes = Vec::new();
        let mut ser = Json::new(&mut bytes);
        let mut map = ser.serialize_map(None).unwrap();
        votes(&mut map, "a\n", &None).unwrap();
        votes(&mut map, "votes", &Some(set)).unwrap();
        quorum_reached(&mut map, "quorumReached", &(count > 11)).unwrap();
        map.end().unwrap();
        let values = (0..count)
            .map(|n| format!(r#""0x{}""#, format!("{n:02x}").repeat(20)))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            bytes,
            format!(
                r#"{{"a\n":null,"votes":[{values}],"quorumReached":{}}}"#,
                count > 11
            )
            .as_bytes()
        );
    }
}

#[test]
fn action_delegates_to_the_stand_in() {
    let mut bytes = Vec::new();
    let mut ser = Json::new(&mut bytes);
    let mut map = ser.serialize_map(None).unwrap();
    action(&mut map, "action", &Tx([42; 45])).unwrap();
    map.end().unwrap();
    assert_eq!(
        bytes,
        format!(r#"{{"action":[{}]}}"#, ["42"; 45].join(",")).as_bytes()
    );
}

#[test]
fn pretty_field_and_non_finite_values() {
    for (n, expected) in [
        (1.25, "1.25"),
        (-0.0, "-0.0"),
        (f64::INFINITY, "null"),
        (f64::NAN, "null"),
    ] {
        let mut bytes = Vec::new();
        let mut ser = Json::pretty(&mut bytes);
        let mut map = ser.serialize_map(None).unwrap();
        field_adu(&mut map, &Float(n)).unwrap();
        field_adu(&mut map, &Float(2.5)).unwrap();
        map.end().unwrap();
        assert_eq!(
            bytes,
            format!("{{\n  \"adu\": {expected},\n  \"adu\": 2.5\n}}").as_bytes()
        );
    }
}
