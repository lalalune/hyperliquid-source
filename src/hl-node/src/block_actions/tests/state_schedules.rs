// SPDX-License-Identifier: MIT
//! Restored schedules. The comparison supplies the signer, as at 0x54848e0.
use super::state_orders::{Node, address, sha256, text};
use super::*;
use node115_abci::state::named_checkpoint_typed::decode_named_checkpoint;
use node115_abci::state::state_maps::ScheduledCancel;
use node115_abci::state::state_records::User;

const SEED: &[u8] = include_bytes!("../../../../../research/work-items/RE-012-i11358-state-file-clocks/clocks.rmp");
const STEPS: &str = include_str!("../../../../../research/work-items/RE-012-i11358-restored-schedules/steps.tsv");
const T0: u64 = 1_704_164_645_678;

fn seed(label: &str, expected: Option<&str>) -> Node {
    let mut state = decode_named_checkpoint(SEED).unwrap();
    let locus = &mut state.locus;
    for (name, perp, spot) in [
        ("A", 60_000_000, 40_000_000),
        ("B", 99_999_999, 0),
        ("C", 0, 200_000_000),
        ("D", 0, 100_000_000),
        ("F", 100_000_000, 0),
    ] {
        let user = User(address(name));
        if perp != 0 {
            let rows = &mut locus.cls.0[0].user_states.user_to_state.0;
            let v = &mut rows.iter_mut().find(|row| row.0 == user).unwrap().1.volume;
            v.scaled = perp;
            v.raw = if name == "B" { 200_000_000 } else { 3 };
        }
        if spot != 0 {
            let rows = &mut locus.scl.user_states.0;
            let v = &mut rows.iter_mut().find(|row| row.0 == user).unwrap().1.volume;
            v.scaled = spot;
            v.raw = 3;
        }
    }
    if label == "second" {
        let mut other = locus.cls.0[0].clone();
        let rows = &mut other.user_states.user_to_state.0;
        let v = &mut rows.iter_mut().find(|row| row.0.0 == address("B")).unwrap().1.volume;
        v.scaled = 1;
        v.raw = 0;
        locus.cls.0.push(other);
    }
    if label == "count" {
        let entries = state.maps.user_to_scheduled_cancel.as_mut().unwrap();
        for (who, n) in [("C", 10), ("A", 9)] {
            entries.insert(User(address(who)), ScheduledCancel { t: None, n });
        }
    }
    if let Some(expected) = expected {
        assert_eq!(sha256(&state), expected, "{label} seed");
    }
    Node::new(state)
}

fn schedule(ledgers: &Ledgers, ms: u64, who: &str, deadline: &str) -> Plan {
    let time = match deadline {
        "-" | "None" => None,
        _ => Some(deadline.parse().unwrap()),
    };
    let body = L1Action::ScheduleCancel { time }.encode(ContainerMode::Map).unwrap();
    let mut signature = [1; 65];
    signature[64] = 27;
    let signed = SignedAction {
        signature,
        vault_address: None,
        action: &body,
        is_frontend: false,
        nonce: ms,
        expires_after: None,
    };
    let payload = encode_payload(ms, &[signed]).unwrap();
    let mut p = plan(&payload, ChainName::Testnet, ledgers).unwrap().unwrap();
    assert_eq!(p.actions.len(), 1);
    let action = &mut p.actions[0];
    assert!(matches!(action.step, Step::ScheduleCancel(at) if at == time));
    action.signer = Ok(address(who));
    action.broadcaster = Some(address("E"));
    if deadline == "-" {
        p.actions.clear();
    }
    p
}

fn replay(label: &str, count: usize) {
    let mut node = None;
    let mut n = 0;
    for line in STEPS.lines() {
        let [series, initial, delta, ns, who, deadline, result, hash] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        if series != label {
            continue;
        }
        let node = node.get_or_insert_with(|| seed(label, Some(initial)));
        let ms = T0 + delta.parse::<u64>().unwrap();
        let mut p = schedule(&node.ledgers, ms, who, deadline);
        p.sub_ms_ns = ns.parse().unwrap();
        let results = node.run(p).unwrap();
        assert_eq!(results.len(), usize::from(deadline != "-"));
        assert_eq!(results.first().map(text).unwrap_or_else(|| "-".into()), result, "{line}");
        assert_eq!(sha256(&node.after()), hash, "{line}");
        n += 1;
    }
    assert_eq!(n, count);
}

#[test]
fn nonce_then_limit_then_volume_then_calendar() {
    replay("limits", 11);
}

#[test]
fn scale_both_markets_and_clear_only_an_existing_time() {
    replay("set", 11);
}

#[test]
fn scheduled_orders_leave_in_the_first_due_bucket() {
    replay("fire", 7);
}

#[test]
fn the_tenth_trigger_can_precede_a_request_in_the_same_block() {
    replay("count", 6);
}

#[test]
fn one_unit_on_the_second_dex_reaches_the_threshold() {
    replay("second", 3);
}

#[test]
fn only_direct_requests_with_known_volumes_can_start() {
    let mut node = seed("set", None);
    let plan = || schedule(&node.ledgers, T0 + 200, "A", "None");
    let mut named = plan();
    named.actions[0].named = Some(([7; 20], 18));
    let mut nested = plan();
    nested.actions[0].multi_sig = Some(PlannedMultiSig {
        outer_wire: Vec::new(),
        inner_index: 18,
        sig_count: 1,
        inner_unsupported: None,
    });
    let direct = plan();
    assert!(direct.check_started(&node.ledgers).is_ok());
    assert!(named.check_started(&node.ledgers).is_err());
    assert!(nested.check_started(&node.ledgers).is_err());

    let restored = &mut node.ledgers.started;
    let section = Started::encode_classes(restored.as_ref());
    assert_eq!(section[0], 2);
    let start = restored.as_mut().unwrap();
    start.classes.as_mut().unwrap().schedules = None;
    let previous = Started::encode_classes(Some(start));
    assert_eq!(previous[0], 1);
    assert_eq!(previous[1..], section[1..previous.len()]);
    let old = node.ledgers.encode();
    let decoded = Ledgers::decode(ChainName::Testnet, &old).unwrap();
    assert_eq!(decoded.encode(), old);
    assert!(direct.check_started(&decoded).is_err());
    super::bundles::block(T0 + 200, "E/0: A/0 noop").check_started(&decoded).unwrap();

    // A fresh file with known zero rows is different. Admission reaches
    // the insufficient-volume tag even for a clear.
    let mut empty = Node::new(decode_named_checkpoint(SEED).unwrap());
    let clear = schedule(&empty.ledgers, T0 + 200, "A", "None");
    assert_eq!(empty.run(clear).unwrap(), [ActionResult::Rejected(0x11d)]);
}

#[test]
fn the_two_volume_lanes_survive_the_local_codec() {
    let node = seed("second", None);
    let encoded = node.ledgers.encode();
    let ledger = Ledgers::decode(ChainName::Testnet, &encoded).unwrap();
    let mut started = ledger.started.unwrap();
    let volumes = &started.classes().unwrap().schedules.as_ref().unwrap().0;
    assert_eq!(volumes.perpetual.len(), 2);
    let v = volumes.aggregate(address("B"));
    assert_eq!((v.scaled, v.raw), (100_000_000, 200_000_000));
    let section = Started::encode_classes(Some(&started));
    for end in 1..section.len() {
        assert!(Started::decode_classes(Some(&mut started), &mut &section[..end]).is_err(), "prefix {end}");
    }
    let mut bad = section;
    bad[0] = 3;
    assert!(Started::decode_classes(Some(&mut started), &mut bad.as_slice()).is_err());
}
