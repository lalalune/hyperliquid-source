//! Replays node #115 sub-deployer table decoder records against
//! `SubDeployers::from_entries`, then checks that `encode_msgpack` writes the
//! decoded table in the order #115 holds it.
//!
//! `oracle.tsv` is re-derived by running the table builder `0x2da2f60` (and its
//! twins `0x3cb9cd0` and `0x4db1490`) with the sorts and the VecDeque
//! conversion it reaches, from their own bytes in the offline interpreter
//! (packet `research/work-items/RE-010-node115-sub-deployer-table-decode`).
//! Every #115 element had an empty address set and carried its input position
//! in the set's unused height word. The records are replayed twice: once with
//! empty sets, the inputs #115 ran on, and once with the position as the one
//! address of each set, so that each set can be followed to its place.

use std::collections::BTreeSet;

use dex_registry::sub_deployers::{
    encode_sub_deployer_element, Hip3DeployAction, SubDeployerTableError, SubDeployers,
};

const ORACLE: &str = include_str!(
    "../../../research/work-items/RE-010-node115-sub-deployer-table-decode/oracle.tsv"
);

type Set = BTreeSet<[u8; 20]>;

fn marker(position: usize) -> Set {
    BTreeSet::from([[position as u8 + 1; 20]])
}

fn empty(_position: usize) -> Set {
    BTreeSet::new()
}

/// Replays every record with `set_of(input position)` as each entry's
/// address set and returns the number of records checked.
fn replay(pass: &str, set_of: fn(usize) -> Set) -> usize {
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
            (Hip3DeployAction::from_tag(tag).unwrap(), set_of(position))
        });
        let result = SubDeployers::from_entries(entries);
        if outcome == "duplicate key" {
            let err = result.expect_err(&format!("{pass} {name}"));
            assert_eq!(err, SubDeployerTableError::DuplicateKey, "{pass} {name}");
            assert_eq!(err.message(), outcome, "{pass} {name}");
            checked += 1;
            continue;
        }
        assert!(outcome.starts_with("ring "), "{pass} {name}: {outcome}");
        let table =
            result.unwrap_or_else(|err| panic!("{pass} {name}: #115 {outcome}, Rust {err:?}"));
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
        let got: Vec<(u8, Set)> = table
            .permissions
            .iter()
            .map(|(&action, addresses)| (action as u8, addresses.clone()))
            .collect();
        let want_sets: Vec<(u8, Set)> = want
            .iter()
            .map(|&(tag, position)| (tag, set_of(position)))
            .collect();
        assert_eq!(got, want_sets, "{pass} {name}");
        // The encoder walks the table in the same order.
        let mut expected = Vec::new();
        dex_registry::msgpack::write_array_len(&mut expected, want.len());
        for &(tag, position) in &want {
            encode_sub_deployer_element(
                &mut expected,
                Hip3DeployAction::from_tag(tag).unwrap(),
                &set_of(position),
            );
        }
        let mut bytes = Vec::new();
        table.encode_msgpack(&mut bytes);
        assert_eq!(bytes, expected, "{pass} {name}");
        checked += 1;
    }
    checked
}

#[test]
fn from_entries_matches_node115_records() {
    // The inputs #115 ran on: every address set empty, so equal actions
    // also have equal sets.
    assert_eq!(replay("empty sets", empty), 22);
    // Each set holds its input position, so the decoded table must carry
    // every set with its own action.
    assert_eq!(replay("marker sets", marker), 22);
}
