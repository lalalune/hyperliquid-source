//! Carry #115 override lookup vectors through the two single-market handlers.
#[path = "override_admission/native.rs"]
mod native;

use action_dispatch::{
    action_wire::Address,
    aliases::{AliasRow, AliasTable, Overrides},
    checks::TradingState,
    router::ROUTER_ARMS,
    selection::{ActionView, Admission, DispatchError, HandlerContext, HandlerResult},
};
use std::{
    cell::Cell,
    collections::{BTreeSet, VecDeque},
};

fn address(id: &str) -> Address {
    let i: u8 = id.parse().unwrap();
    let mut key = std::array::from_fn(|n| n as u8);
    key[0] = if i < 64 { 0x80 } else { 0xfe };
    key[19] = 3 * (i % 64);
    key
}

fn ring<T>(mut rows: impl ExactSizeIterator<Item = T>, wrapped: bool) -> VecDeque<T> {
    let mut map = VecDeque::with_capacity(rows.len() + 1);
    if wrapped {
        map.push_front(rows.next().unwrap());
    }
    map.extend(rows);
    assert_eq!(!map.as_slices().1.is_empty(), wrapped);
    map
}

#[test]
fn override_precedes_owner_then_restrictions_and_freeze() {
    assert_eq!(std::mem::size_of::<native::Account>(), 0xb8);
    assert_eq!(std::mem::size_of::<(Address, native::Account)>(), 0xd0);
    assert_eq!(std::mem::offset_of!(native::Exchange, map), 0xa18);
    let vectors =
        include_str!("../../../research/work-items/RE-010-node115-override-lookups/vectors.tsv");
    let mut counts = [0; 2];
    for line in vectors.lines().skip(1) {
        let [layout, head, keys, _, targets, query, result, _, _] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let original = address(query);
        let expected = (result != "-").then(|| address(result));
        let pairs: Vec<_> = keys
            .split_terminator(',')
            .map(address)
            .zip(targets.split_terminator(',').map(address))
            .collect();
        let rows = pairs.iter().map(|&(k, target)| {
            (
                k,
                native::Account {
                    before: [0x55; 0xa0],
                    target,
                },
            )
        });
        let (tree, deque);
        let (map, overrides) = if layout == "tree" {
            tree = pairs.iter().copied().collect();
            (native::Map::Large(rows.collect()), Overrides::Tree(&tree))
        } else {
            let wrap = head != "0";
            deque = ring(pairs.iter().copied(), wrap);
            (
                native::Map::Small(ring(rows, wrap)),
                Overrides::Ring(&deque),
            )
        };
        let ctx = native::Exchange {
            prefix: [0; 0xa18],
            map,
        };
        assert_eq!(
            native::resolve(&ctx, &Cell::new(original)),
            expected,
            "{line}"
        );
        counts[usize::from(expected.is_some())] += 1;
        let owner = [0x33; 20];
        let effective = expected.unwrap_or(owner);
        let alias = AliasRow {
            hash: 0,
            key: original,
            target: owner,
        };
        let mut state = TradingState::default();
        state.spot.pairs.push([0, 1]);
        state.spot.frozen = vec![None, Some(BTreeSet::from([effective]))];
        let mut gate = Admission {
            overrides,
            aliases: AliasTable {
                rows: &[alias],
                controls: &[],
                buckets: &[],
                seeds: [0; 2],
            },
            restricted: &BTreeSet::from([effective]),
            state: &mut state,
            accounts: &mut Default::default(),
            selector: &Default::default(),
        };
        let context = HandlerContext::default();
        let mut data = [0; 32];
        data[16..20].copy_from_slice(&10_000u32.to_le_bytes());
        let mut run = |arm: usize, blocked: bool| {
            if !blocked {
                gate.state.spot.frozen[1] = None;
            }
            data[..8].copy_from_slice(&ROUTER_ARMS[arm].canonical_tag.to_le_bytes());
            gate.handle(
                ActionView::inline(&data),
                original,
                &context,
                |_, _| unreachable!(),
                |c| (c.original, c.effective),
            )
        };
        assert_eq!(run(37, true), Err(DispatchError::Rejected(0x120)));
        assert_eq!(run(35, true), Err(DispatchError::Rejected(0x16e)));
        assert_eq!(
            run(35, false),
            Ok(HandlerResult::Forwarded((original, effective)))
        );
    }
    println!("miss/hit {counts:?}");
    assert_eq!(counts, [412, 714]);
}
