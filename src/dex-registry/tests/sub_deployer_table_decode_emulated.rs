//! Replays node #115 sub-deployer table decoder records against
//! `SubDeployers::from_entries`, then checks that `encode_msgpack` writes the
//! decoded table in the order #115 holds it.
//!
//! `oracle.tsv` is re-derived by running the table builder `0x2da2f60` (and its
//! twins `0x3cb9cd0` and `0x4db1490`) with the sorts and the VecDeque
//! conversion it reaches, from their own bytes in the offline interpreter
//! (packet `research/work-items/RE-010-node115-sub-deployer-table-decode`).
//! Each #115 element carries its input position as a marker; here the marker
//! is the one address in the element's set.

use std::collections::BTreeSet;

use dex_registry::sub_deployers::{
    encode_sub_deployer_element, Hip3DeployAction, SubDeployerTableError, SubDeployers,
};

const ORACLE: &str = include_str!(
    "../../../research/work-items/RE-010-node115-sub-deployer-table-decode/oracle.tsv"
);

fn marker(position: usize) -> BTreeSet<[u8; 20]> {
    BTreeSet::from([[position as u8 + 1; 20]])
}

#[test]
fn from_entries_matches_node115_records() {
    let mut checked = 0;
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, tags, _capacity, outcome, order, _sort, _heap] = fields[..] else {
            panic!("malformed record {line}");
        };
        let tags: Vec<u8> = if tags == "-" {
            Vec::new()
        } else {
            tags.split(',').map(|t| t.parse().unwrap()).collect()
        };
        let entries = tags.iter().enumerate().map(|(position, &tag)| {
            (Hip3DeployAction::from_tag(tag).unwrap(), marker(position))
        });
        let result = SubDeployers::from_entries(entries);
        if outcome == "duplicate key" {
            let err = result.expect_err(name);
            assert_eq!(err, SubDeployerTableError::DuplicateKey, "{name}");
            assert_eq!(err.message(), outcome, "{name}");
            checked += 1;
            continue;
        }
        assert!(outcome.starts_with("ring "), "{name}: {outcome}");
        let table = result.unwrap_or_else(|err| panic!("{name}: #115 {outcome}, Rust {err:?}"));
        let want: Vec<(u8, usize)> = if order == "empty" {
            Vec::new()
        } else {
            order
                .split(' ')
                .map(|item| {
                    let (tag, position) = item.split_once('@').unwrap();
                    (tag.parse().unwrap(), position.parse().unwrap())
                })
                .collect()
        };
        let got: Vec<(u8, BTreeSet<[u8; 20]>)> = table
            .permissions
            .iter()
            .map(|(&action, addresses)| (action as u8, addresses.clone()))
            .collect();
        let want_sets: Vec<(u8, BTreeSet<[u8; 20]>)> = want
            .iter()
            .map(|&(tag, position)| (tag, marker(position)))
            .collect();
        assert_eq!(got, want_sets, "{name}");
        // The encoder walks the table in the same order.
        let mut expected = Vec::new();
        dex_registry::msgpack::write_array_len(&mut expected, want.len());
        for &(tag, position) in &want {
            encode_sub_deployer_element(
                &mut expected,
                Hip3DeployAction::from_tag(tag).unwrap(),
                &marker(position),
            );
        }
        let mut bytes = Vec::new();
        table.encode_msgpack(&mut bytes);
        assert_eq!(bytes, expected, "{name}");
        checked += 1;
    }
    assert_eq!(checked, 22);
}
