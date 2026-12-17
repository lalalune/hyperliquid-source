//! Binds the `vaultSummaries` writer to the observations re-derived from node #115 by
//! `research/work-items/RE-012-node115-vault-summaries-response/verify.py`.
use std::collections::BTreeSet;

use info_api::request::InfoRequestKind;
use info_api::response::vault_summaries::{
    write_vault_summaries, VaultRelationship, VaultSummary, VAULT_SUMMARY_FIELDS,
};

const RECORDS: &str = include_str!(
    "../../../research/work-items/RE-012-node115-vault-summaries-response/records.json"
);

// Every JSON value that follows `"<name>": ` in the packet's records, in document order.
fn values(name: &str) -> Vec<&'static str> {
    let needle = format!("\"{name}\": ");
    RECORDS
        .match_indices(&needle)
        .map(|(at, _)| {
            let rest = &RECORDS[at + needle.len()..];
            let end = rest.find([',', '\n']).unwrap();
            rest[..end].trim_matches('"')
        })
        .collect()
}

fn sample(relationship: VaultRelationship) -> VaultSummary {
    VaultSummary {
        name: "vault".into(),
        vault_address: [0xab; 20],
        leader: [0x01; 20],
        tvl: 2.5,
        is_closed: false,
        relationship,
        create_time_millis: 7,
    }
}

fn render(records: &[VaultSummary]) -> String {
    let mut out = Vec::new();
    write_vault_summaries(&mut out, records).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn request_tag_and_variant_index_match_the_deserializer() {
    assert_eq!(values("request_tag"), ["vaultSummaries"]);
    assert_eq!(values("field_index"), ["14"]);
    let kind = InfoRequestKind::VaultSummaries;
    assert_eq!(kind.as_wire_name(), "vaultSummaries");
    assert_eq!(kind.discriminant(), 14);
    assert_eq!(kind.payload_fields(), ["leader"]);
}

#[test]
fn record_keys_follow_the_native_writer_order() {
    assert_eq!(values("key"), VAULT_SUMMARY_FIELDS);
    let text = render(&[sample(VaultRelationship::Normal)]);
    let mut previous = 0;
    for key in VAULT_SUMMARY_FIELDS {
        let at = text.find(&format!("\"{key}\":")).unwrap();
        assert!(at > previous, "{key} out of order in {text}");
        previous = at;
    }
    assert_eq!(text.matches("\":").count(), VAULT_SUMMARY_FIELDS.len() + 1);
}

#[test]
fn relationship_tags_match_the_variant_records() {
    assert_eq!(values("enum"), ["VaultRelationship"; 3]);
    assert_eq!(values("variant"), ["normal", "child", "parent"]);
    let children = BTreeSet::from([[0x02; 20], [0x01; 20]]);
    let variants = [
        VaultRelationship::Normal,
        VaultRelationship::Child,
        VaultRelationship::Parent {
            child_addresses: children,
        },
    ];
    for (variant, name) in variants.into_iter().zip(values("variant")) {
        let text = render(&[sample(variant)]);
        assert!(
            text.contains(&format!(r#""relationship":{{"type":"{name}""#)),
            "{text}"
        );
    }
}

#[test]
fn parent_children_follow_the_btree_walk_order() {
    assert_eq!(values("key_size"), ["20"]);
    assert_eq!(values("capacity"), ["11"]);
    let children: BTreeSet<[u8; 20]> = (0u8..30).rev().map(|i| [i; 20]).collect();
    let text = render(&[sample(VaultRelationship::Parent {
        child_addresses: children,
    })]);
    let start = text.find("\"childAddresses\":[").unwrap() + "\"childAddresses\":[".len();
    let list = &text[start..start + text[start..].find(']').unwrap()];
    let written: Vec<&str> = list.split(',').map(|item| item.trim_matches('"')).collect();
    let expected: Vec<String> = (0u8..30)
        .map(|i| format!("0x{}", format!("{i:02x}").repeat(20)))
        .collect();
    assert_eq!(written, expected);
}
