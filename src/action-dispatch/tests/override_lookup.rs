//! Exercise the owned address projections against the #115 ring and B-tree traces.
use action_dispatch::{action_wire::Address, aliases::Overrides};
use std::collections::{BTreeMap, VecDeque};

#[path = "override_lookup/native.rs"]
mod native;

fn address(id: &str) -> Address {
    let id = id.parse::<u8>().unwrap();
    let mut key = std::array::from_fn(|i| i as u8);
    key[0] = if id < 64 { 0x80 } else { 0xfe };
    key[19] = (id % 64) * 3;
    key
}

#[test]
fn override_lookup_follows_the_first_result_at_most_once() {
    let vectors =
        include_str!("../../../research/work-items/RE-010-node115-override-lookups/vectors.tsv");
    let mut counts = [0; 3];
    for line in vectors.lines().skip(1) {
        let [layout, head, keys, _, targets, query, result, _, _] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let inputs = keys.split_terminator(',').map(address).collect::<Vec<_>>();
        let values = targets
            .split_terminator(',')
            .map(address)
            .collect::<Vec<_>>();
        assert_eq!(inputs.len(), values.len());
        let rows = inputs.iter().zip(&values).map(|(&key, &target)| {
            (
                key,
                native::Account {
                    before: std::cell::Cell::new([0; 0xa0]),
                    target,
                },
            )
        });
        let map = if layout == "tree" {
            native::Map::Large(rows.collect())
        } else {
            let mut ring = VecDeque::with_capacity(rows.len() + 1);
            let mut rows = rows;
            if head != "0" {
                ring.push_front(rows.next().unwrap());
            }
            ring.extend(rows);
            assert_eq!(
                ring.as_slices().0.len(),
                if head == "0" { inputs.len() } else { 1 }
            );
            native::Map::Small(ring)
        };
        let exchange = native::Exchange {
            prefix: [0; 0xa18],
            map,
        };
        let mut pairs = inputs.into_iter().zip(values);
        let key = address(query);
        let expected = (result != "-").then(|| address(result));
        let actual = if layout == "tree" {
            counts[0] += 1;
            let tree: BTreeMap<_, _> = pairs.collect();
            Overrides::Tree(&tree).resolve(&key)
        } else {
            assert_eq!(layout, "ring");
            let mut ring = VecDeque::with_capacity(pairs.len() + 1);
            let wrap = head != "0";
            if wrap {
                ring.push_front(pairs.next().unwrap());
            }
            ring.extend(pairs);
            assert_eq!(!ring.as_slices().1.is_empty(), wrap);
            counts[1 + usize::from(wrap)] += 1;
            Overrides::Ring(&ring).resolve(&key)
        };
        assert_eq!(actual, expected, "{line}");
        assert_eq!(native::resolve(&exchange, &key), expected, "{line}");
    }
    assert_eq!(counts[0], 389);
    assert_eq!(counts[1] + counts[2], 737);
}
