// SPDX-License-Identifier: MIT
//! RE-009 #3923. Blocks of bundles on a #115 state file, and the order in a bundle:
//! `bundles115.py` of the packet interprets `0x5961480` and `0x548c8e0`.
use node115_abci::state::named_checkpoint_typed::decode_named_checkpoint;

use super::state_orders::{Node, START, address, sha256, step_of, text};
use super::*;
use crate::block_actions::bundles::Bundle;
use crate::modify;

const BLOCKS: &str = include_str!("../../../../../research/work-items/RE-009-i3923-bundle-admission/blocks.tsv");
const ORDER: &str = include_str!("../../../../../research/work-items/RE-009-i3923-bundle-admission/order.tsv");

/// A block of the table; `parse` of `bundles115.py` has the format.
pub(super) fn block(time_ms: u64, text: &str) -> Plan {
    let (mut bundles, mut actions) = (Vec::new(), Vec::new());
    // The name, and the nonce behind the slash.
    let sent = |text: &str| {
        let (name, nonce) = text.split_once('/').unwrap();
        (name.to_owned(), time_ms.checked_add_signed(nonce.parse().unwrap()).unwrap())
    };
    for bundle in text.split(" | ") {
        let (head, rest) = bundle.split_once(':').unwrap();
        let (sender, nonce) = sent(head);
        let rows: Vec<_> = rest.split(';').map(str::trim).filter(|row| !row.is_empty()).collect();
        bundles.push(Bundle { broadcaster: address(&sender), nonce, actions: rows.len() });
        for row in rows {
            let [who, kind, args @ ..] = &row.split(' ').collect::<Vec<_>>()[..] else { panic!("{row}") };
            let (who, nonce) = sent(who);
            // `D+P`: the key P of D.
            let key = who.split_once('+').map_or(&*who, |(_, key)| key);
            actions.push(Planned {
                context: ActionContext { chain: ChainSelector::Testnet, nonce, vault_address: None, expires_after: None },
                signer: Ok(address(key)),
                known_user: true,
                named: None,
                multi_sig: None,
                broadcaster: Some(address(&sender)),
                step: step_of(kind, args),
            });
        }
    }
    Plan { chain: ChainName::Testnet, time_ms, sub_ms_ns: 0, bundles, actions }
}

#[test]
fn bundles_give_the_replies_and_files_of_115() {
    let mut node = Node::new(decode_named_checkpoint(START).unwrap());
    for line in BLOCKS.lines() {
        let [time, bundles, replies, sha] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let results = node.run(block(time.parse().unwrap(), bundles)).unwrap();
        let expected: Vec<_> = replies.split(" | ").flat_map(|row| row.split("; ")).filter(|row| *row != "-").collect();
        assert_eq!(results.iter().map(text).collect::<Vec<_>>(), expected, "{bundles}");
        assert_eq!(sha256(&node.after()), sha, "{bundles}");
    }
}

/// `*` marks an action inside a `multiSig`.
fn planned(kind: &str) -> Planned {
    let (kind, inside) = kind.strip_prefix('*').map_or((kind, false), |kind| (kind, true));
    let order = |tif| Order {
        asset: 0,
        is_buy: true,
        price: Quantity::from_atoms(500_000_000).unwrap(),
        size: Quantity::from_atoms(400_000_000).unwrap(),
        reduce_only: false,
        order_type: OrderType::Limit(tif),
        cloid: None,
    };
    let (gtc, alo, ioc) = (order(TimeInForce::Gtc), order(TimeInForce::Alo), order(TimeInForce::Ioc));
    let orders = |orders: &[Order]| Step::Order(perp_ledger::batch(orders, Grouping::Na, false).unwrap());
    let modifies = |orders: &[Order], is_batch| {
        let rows: Vec<_> = orders.iter().map(|order| Modification { oid: OrderId::Numeric(1), order: order.clone() }).collect();
        Step::Modify(modify::Request::new(&rows, false, is_batch).unwrap())
    };
    let step = match kind {
        "cancel" => step_of("cancel", &["0:1"]),
        "cloid" => step_of("cloid", &["0:1"]),
        "gtc" => orders(&[gtc]),
        "alo" => orders(&[alo]),
        "alo+alo" => orders(&[alo.clone(), alo]),
        "alo+gtc" => orders(&[alo, gtc]),
        "none" => orders(&[]),
        "modify-gtc" => modifies(&[gtc], false),
        "modify-alo" => modifies(&[alo], false),
        "modifies-alo" => modifies(&[alo.clone(), alo], true),
        "modifies-mix" => modifies(&[alo, ioc], true),
        kind => step_of(kind, &["x"]),
    };
    let multi_sig =
        inside.then(|| PlannedMultiSig { outer_wire: Vec::new(), inner_index: 0, sig_count: 1, inner_unsupported: None });
    let context = ActionContext { chain: ChainSelector::Testnet, nonce: 0, vault_address: None, expires_after: None };
    Planned { context, signer: Ok([1; 20]), known_user: true, named: None, multi_sig, broadcaster: None, step }
}

#[test]
fn a_bundle_runs_in_the_order_of_115() {
    for line in ORDER.lines() {
        let (kinds, order) = line.split_once('\t').unwrap();
        let mut rows: Vec<_> = kinds.split(' ').map(planned).enumerate().collect();
        rows.sort_by_key(|(_, action)| action.turn());
        let got: Vec<_> = rows.iter().map(|(index, _)| index.to_string()).collect();
        assert_eq!(got.join(" "), order, "{kinds}");
    }
}

/// Without a state file nobody is known to be a broadcaster. The bundles are then let in
/// and their nonces are not looked at, but the order is that of #115.
#[test]
fn without_a_state_file_bundles_are_only_ordered() {
    let mut ledgers = Ledgers::new(ChainName::Testnet);
    ledgers.spot.user_states.insert(address("A"), BTreeMap::new());
    let time_ms = 1_704_164_646_678;
    // The two actions have one nonce, so the one that runs first gets it.
    let results = block(time_ms, "G/0: A/1 name x; A/1 noop | G/0: A/2 noop").run(&mut ledgers, 1).unwrap();
    assert_eq!(results.iter().map(text).collect::<Vec<_>>(), ["refused 0xcd", "done", "done"]);
    assert_eq!((ledgers.replay.counters.attempts, ledgers.replay.counters.admitted), (3, 2));
    assert_eq!(ledgers.replay.rings.keys().collect::<Vec<_>>(), [&address("A")]);
}
