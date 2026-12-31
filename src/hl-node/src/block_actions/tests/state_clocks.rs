// SPDX-License-Identifier: MIT
//! RE-012 #11358. The post-only period and field `s` of `ust` after a start from a state file:
//! `clocks115.py` of the packet interprets #115 on `clocks.rmp`.
use node115_abci::state::named_checkpoint_typed::clearing::{Approval, MainOrHip3, StarState};
use node115_abci::state::named_checkpoint_typed::{NamedCheckpoint, decode_named_checkpoint};
use node115_abci::state::state_records::User;
use node115_abci::state::state_scalars::Scalar;

use super::bundles::block;
use super::state_orders::{Node, address, sha256, step_of, text};
use super::*;
use crate::state_start;

const START: &[u8] = include_bytes!("../../../../../research/work-items/RE-012-i11358-state-file-clocks/clocks.rmp");
const ALTERNATE: &[u8] = include_bytes!("../../../../../research/work-items/RE-009-node115-abci-named-checkpoint/alternate.rmp");
const BLOCKS: &str = include_str!("../../../../../research/work-items/RE-012-i11358-state-file-clocks/blocks.tsv");
const CLASSES: &str = include_str!("../../../../../research/work-items/RE-012-i11358-state-file-clocks/class.tsv");

/// The three fields as the tables have them.
fn period(state: &NamedCheckpoint) -> String {
    let [last, until] = [0, 1].map(|at| {
        let time = state.times[at].unwrap();
        format!("{}/{}/{}", time.date.packed, time.seconds_of_day, time.nanoseconds)
    });
    let Some(Scalar::U64(height)) = state.scalars[2] else { panic!("{:?}", state.scalars) };
    format!("{last} {until} {height}")
}

#[test]
fn blocks_write_the_clocks_of_115() {
    let start = decode_named_checkpoint(START).unwrap();
    let mut node = Node::new(start.clone());
    assert!(node.after() == start);
    for line in BLOCKS.lines() {
        let [time, _, bundles, replies, words, sha] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let ns: u64 = time.parse().unwrap();
        let plan = Plan { sub_ms_ns: (ns % 1_000_000) as u32, ..block(ns / 1_000_000, bundles) };
        // Each block also goes through the stored form of the ledgers, as in a restart.
        let results = node.run(plan).unwrap();
        let expected: Vec<_> = replies.split(" | ").flat_map(|row| row.split("; ")).filter(|row| *row != "-").collect();
        assert_eq!(results.iter().map(text).collect::<Vec<_>>(), expected, "{bundles}");
        let after = node.after();
        assert_eq!(period(&after), words, "{time} {bundles}");
        assert_eq!(sha256(&after), sha, "{time} {bundles}");
    }
}

/// The state of a row of `class.tsv`.
fn changed(change: &str) -> NamedCheckpoint {
    let mut state = decode_named_checkpoint(START).unwrap();
    let outcomes = &mut state.locus.scl.meta.outr;
    let token = u64::from(change != "quote");
    if matches!(change, "outcome" | "quote") {
        outcomes.utd = [token].into();
    }
    if matches!(change, "side" | "quote") {
        outcomes.tto.0 = vec![(token, 5)];
    }
    if matches!(change, "open" | "list") {
        let other = decode_named_checkpoint(ALTERNATE).unwrap();
        let mut record = other.locus.cls.0[0].moh.clone();
        let MainOrHip3::Hip3(hip) = &mut record else { panic!("no deployer") };
        hip.star = (change == "list").then(|| StarState {
            approved: [("A", Some((true, false))), ("S", Some((true, true))), ("B", None)]
                .map(|(name, row)| (User(address(name)), row.map(|(r, b)| Approval { r, b })))
                .into(),
            mes: BTreeMap::new(),
        });
        state.locus.cls.0[0].moh = record;
    }
    state
}

fn hex(name: &str) -> String {
    address(name).iter().fold("0x".into(), |text, byte| format!("{text}{byte:02x}"))
}

#[test]
fn cancels_set_the_class_of_115() {
    for line in CLASSES.lines() {
        let [change, name, kind, args, result, class, last, sha] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let args: Vec<_> = args.split(' ').filter(|arg| *arg != "-").collect();
        let time_ms = 1_704_164_645_778;
        let start = changed(change);
        let mut node = Node::new(start.clone());
        let mut plan = block(time_ms, &format!("E/0: {name}/0 noop"));
        // Without the bundle and its nonce.
        plan.bundles.clear();
        match kind {
            // The table has the effect of `0x2bf9910` alone.
            "scheduled" => {
                plan.actions.clear();
                let deadline = schedule_cancel::moment(time_ms);
                let entry = exchange::action_dispatch::schedule_cancel::Entry { fired_count: 0, deadline };
                node.ledgers.scheduled_cancels.entries.insert(address(name), entry);
            }
            "agent" => plan.actions[0].step = Step::ApproveAgent { agent: [0x5a; 20], name: None },
            "convert" => {
                let body = format!(r#"{{"authorizedUsers":["{}","{}"],"threshold":2}}"#, hex("B"), hex("C"));
                plan.actions[0].step = Step::ConvertMultiSig(multi_sig_users::parse(&body));
            }
            _ => plan.actions[0].step = step_of(kind, &args),
        }
        let results = node.run(plan).unwrap();
        assert_eq!(results.first().map_or("done".into(), text), result, "{line}");
        let mut after = node.after();
        if kind == "scheduled" {
            assert!(after.perp_dexs != start.perp_dexs);
            after.maps.user_to_scheduled_cancel = start.maps.user_to_scheduled_cancel.clone();
        }
        let row = &after.locus.ust.rows.iter().find(|(user, _)| user.0 == address(name)).unwrap().1;
        assert_eq!(row.s.map_or("-", |s| if s == state_start::Side::V { "v" } else { "s" }), class, "{line}");
        assert!(period(&after).starts_with(last), "{line}");
        assert_eq!(sha256(&after), sha, "{line}");
    }
}

/// A directory of an older hl-node has no classes. It decodes, and its blocks and its file are refused.
#[test]
fn a_directory_without_the_classes_is_read_and_not_continued() {
    let mut node = Node::new(decode_named_checkpoint(START).unwrap());
    let new = node.ledgers.encode();
    node.ledgers.started.as_mut().unwrap().classes = None;
    let prices = &mut node.ledgers.perps.prices;
    (prices.last_hlp_cancel, prices.post_only_until) = (None, None);
    let old = node.ledgers.encode();
    assert!(old.len() < new.len());
    node.ledgers = Ledgers::decode(ChainName::Testnet, &old).unwrap();
    assert_eq!(node.ledgers.encode(), old);
    let mut state = decode_named_checkpoint(START).unwrap();
    let (height, round) = (state.locus.ctx.height, state.locus.ctx.round);
    assert!(state_start::update(&mut state, &node.ledgers, height, round).unwrap_err().contains("fresh directory"));
    let plan = block(1_704_164_645_778, "E/0: A/0 noop");
    assert!(node.run(plan).unwrap_err().contains("fresh directory"));
}

/// Classes can end an older ledger or precede the optional vault relationships.
#[test]
fn only_the_canonical_classes_decode() {
    let mut ledger = Node::new(decode_named_checkpoint(START).unwrap()).ledgers;
    // The weight that users bought, field `r` of `ust`, is the last section. An older ledger has none.
    let whole = ledger.encode();
    assert_eq!(Ledgers::decode(ChainName::Testnet, &whole).unwrap().encode(), whole);
    assert!(!std::mem::take(&mut ledger.replay.reserved).is_empty());
    let full = ledger.encode();
    let relationships = ledger.vaults.encode_relationships();
    assert!(full.ends_with(&relationships));

    // Round-trip just the original vault rows to recover the same ledger
    // before it stored relationships. Keep all earlier sections intact.
    let rows = ledger.vaults.encode();
    let mut input = rows.as_slice();
    ledger.vaults = Vaults::decode(&mut input).unwrap();
    assert!(input.is_empty());
    let classes = ledger.encode();
    let section = state_start::Started::encode_classes(ledger.started.as_ref());
    assert!(classes.ends_with(&section));
    ledger.started.as_mut().unwrap().classes = None;
    let before = ledger.encode();

    assert_eq!(&classes[before.len()..], section.as_slice());
    // Builders and spot trades have empty rows between classes and relationships.
    let tail = &full[classes.len()..];
    let empty = tail.strip_suffix(relationships.as_slice()).unwrap();
    assert!(empty.iter().all(|&byte| byte == 0));
    let decode = |bytes: &[u8]| Ledgers::decode(ChainName::Testnet, bytes);
    assert_eq!(decode(&before).unwrap().encode(), before);
    for (prefix, bytes) in [(&before, &classes), (&classes, &full)] {
        assert!(bytes.len() > prefix.len() && bytes.starts_with(prefix));
        assert_eq!(&decode(bytes).unwrap().encode(), bytes);
        for end in prefix.len() + 1..bytes.len() {
            assert!(decode(&bytes[..end]).is_err(), "prefix {end}");
        }
        assert!(decode(&[&bytes[..], &[0]].concat()).is_err());
    }

    // A second complete, valid section must not be consumed as an optional tail.
    assert!(decode(&[&classes[..], &section].concat()).is_err());
    assert!(decode(&[&classes[..], &section, tail].concat()).is_err());
    assert!(decode(&[&full[..], &relationships].concat()).is_err());
    assert!(decode(&[&full[..], &section, tail].concat()).is_err());
}
