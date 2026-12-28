// SPDX-License-Identifier: MIT
//! RE-012 #11358. State-file actions, with signer recovery supplied.
use super::bundles::block;
use super::state_orders::{Node, address, sha256, text};
use super::*;
use node115_abci::state::named_checkpoint_typed::decode_named_checkpoint;
use node115_abci::state::named_checkpoint_typed::exchange::{ExtraAgent, MainAgent};
use node115_abci::state::state_records::User;

const CLOCKS: &[u8] = include_bytes!("../../../../../research/work-items/RE-012-i11358-state-file-clocks/clocks.rmp");
const T0: u64 = 1_704_164_645_678;

fn seed(label: &str, expected: &str) -> Node {
    let mut state = decode_named_checkpoint(CLOCKS).unwrap();
    let owner = User(address("A"));
    let mut list = Vec::new();
    for (name, byte) in [("one", 0x41), ("two", 0x42), ("three", 0x43)] {
        let key = User([byte; 20]);
        list.push(ExtraAgent {
            name: name.into(),
            address: key,
            valid_until: None,
        });
        state.agent_tracker.agent_to_user.0.push((key, owner));
    }
    state.agent_tracker.user_to_extra_agents.0.push((owner, list));
    if matches!(label, "owners" | "account") {
        let key = User([0x41; 20]);
        state
            .agent_tracker
            .address_to_nonce_set
            .0
            .insert(1, (key, [T0 - 5000].into()));
        for who in ["B", "C"] {
            let owner = User(address(who));
            let address = User([owner.0[0] + 4; 20]);
            let agents = vec![ExtraAgent {
                name: "other".into(),
                address,
                valid_until: None,
            }];
            state.agent_tracker.user_to_extra_agents.0.push((owner, agents));
            state.agent_tracker.agent_to_user.0.push((address, owner));
        }
        if label == "account" {
            // H has an empty UST record in clocks.rmp.
            let row = state.locus.ust.get(&User(address("H"))).unwrap().clone();
            state.locus.ust.rows.push((key, row));
        }
    }
    if label == "primary" {
        for who in ["A", "B", "C"] {
            let owner = User(address(who));
            let address = User([owner.0[0] + 7; 20]);
            let agent = MainAgent {
                valid_until: None,
                address,
            };
            state.agent_tracker.user_to_main_agent.0.push((owner, agent));
            state.agent_tracker.agent_to_user.0.push((address, owner));
        }
    }
    assert_eq!(sha256(&state), expected);
    Node::new(state)
}

fn plan(ms: u64, ns: u32, owner: &str, name: &str) -> Plan {
    let mut p = block(T0 + ms, &format!("E/0: {owner}/0 noop"));
    p.sub_ms_ns = ns;
    p.bundles.clear();
    if name == "-" {
        p.actions.clear();
    } else {
        p.actions[0].step = Step::ApproveAgent {
            agent: [0; 20],
            name: Some(name.to_owned()),
        };
    }
    p
}

const STEPS: &str = include_str!("../../../../../research/work-items/RE-012-i11358-restored-agent-clear/steps.tsv");

fn progression(label: &str) -> usize {
    let mut node = None;
    let mut n = 0;
    for line in STEPS.lines() {
        let [series, start, ms, ns, who, name, status, expected] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        if series != label {
            continue;
        }
        let ctx = node.get_or_insert_with(|| seed(label, start));
        let result = ctx
            .run(plan(ms.parse().unwrap(), ns.parse().unwrap(), who, name))
            .unwrap();
        assert_eq!(result.len(), usize::from(name != "-"));
        let shown = result.first().map(text).unwrap_or_else(|| "-".into());
        assert_eq!(shown, status, "{line}");
        let after = ctx.after();
        assert_eq!(sha256(&after), expected, "{line}");
        n += 1;
    }
    n
}

#[test]
fn restores_misses_in_writer_order() {
    assert_eq!(progression("missing"), 6);
}

#[test]
fn pending_removals_and_two_swap_removes_survive_restarts() {
    assert_eq!(progression("owners"), 6);
}

#[test]
fn keeps_the_nonce_ring_of_an_account() {
    assert_eq!(progression("account"), 2);
}

#[test]
fn deadline_is_inclusive_to_the_nanosecond() {
    for series in ["before", "due", "after"] {
        assert_eq!(progression(series), 2);
    }
}

#[test]
fn name_and_deadline_checks_still_run() {
    assert_eq!(progression("names"), 3);
}

#[test]
fn unsupported_grants_and_routes_still_refuse_the_block() {
    let expected = STEPS.lines().next().unwrap().split('\t').nth(1).unwrap();
    let node = seed("missing", expected);
    let start = node.ledgers.encode();
    let mut grant = plan(100, 0, "A", "two");
    grant.actions[0].step = Step::ApproveAgent {
        agent: [1; 20],
        name: Some("two".into()),
    };
    let mut vault = plan(100, 0, "A", "two");
    vault.actions[0].named = Some(([4; 20], 0));
    let mut nested = plan(100, 0, "A", "two");
    nested.actions[0].multi_sig = Some(PlannedMultiSig {
        outer_wire: Vec::new(),
        inner_index: 0,
        sig_count: 1,
        inner_unsupported: None,
    });
    for bad in [grant, vault, nested] {
        assert!(bad.check_started(&node.ledgers).is_err());
    }
    assert_eq!(node.ledgers.encode(), start);
}

#[test]
fn name_suffix_selects_primary_removal_if_the_prefix_is_empty() {
    assert_eq!(progression("primary"), 3);
}
