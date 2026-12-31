// SPDX-License-Identifier: MIT
//! RE-012 #11358. The state files that #115 wrote after each step on `orders.rmp`:
//! `orders115.py` of the packet interprets its admission, its cancels and its writer.
use node115_abci::state::named_checkpoint_typed::{NamedCheckpoint, decode_named_checkpoint};

use super::*;
use crate::state_start;

pub(super) const START: &[u8] = include_bytes!("../../../../../research/work-items/RE-012-i11358-state-file-cancels/orders.rmp");
const STEPS: &str = include_str!("../../../../../research/work-items/RE-012-i11358-state-file-cancels/steps.tsv");

/// A step of the table, with the block time, the key and the broadcaster of the bundle.
struct Row {
    time_ms: u64,
    key: Address,
    broadcaster: Option<Address>,
    kind: &'static str,
    args: Vec<&'static str>,
    result: &'static str,
    sha256: &'static str,
}

pub(super) fn address(name: &str) -> Address {
    match name {
        "A" => [0x91; 20],
        "B" => [0x23; 20],
        "C" => [0x12; 20],
        "D" => [0x71; 20],
        "E" => [0x9d; 20],
        "F" => [0x0f; 20],
        "G" => [0x44; 20],
        "P" => [0x31; 20],
        "Q" => [0x32; 20],
        "R" => [0x33; 20],
        // Addresses of HLP, an account with the class `s`, and a system address.
        "H" => PROTECTED_VAULT_SET_A[0],
        "J" => PROTECTED_VAULT_SET_B[0],
        "K" => PROTECTED_VAULT_SET_B[1],
        "S" => [0x53; 20],
        "T" => std::array::from_fn(|at| [0x20, 1, 0][if at == 0 { 0 } else if at == 19 { 1 } else { 2 }]),
        // Known to nobody.
        "X" => [0x77; 20],
        _ => panic!("account {name}"),
    }
}

fn rows() -> Vec<Row> {
    let row = |line: &'static str| {
        let [time, name, kind, args, result, sha256] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let (who, sender) = name.split_once('@').map_or((name, None), |(who, sender)| (who, Some(sender)));
        // `D+P`: the key P of D.
        let key = who.split_once('+').map_or(who, |(_, key)| key);
        let args = args.split(' ').filter(|arg| *arg != "-").collect();
        Row { time_ms: time.parse().unwrap(), key: address(key), broadcaster: sender.map(address), kind, args, result, sha256 }
    };
    STEPS.lines().map(row).collect()
}

fn step(row: &Row) -> Step {
    step_of(row.kind, &row.args)
}

pub(super) fn step_of(kind: &str, args: &[&str]) -> Step {
    let pairs = |id: fn(u64) -> OrderId| {
        let pair = |arg: &&str| {
            let (asset, n) = arg.split_once(':').unwrap();
            (asset.parse().unwrap(), id(n.parse().unwrap()))
        };
        Step::Cancel(args.iter().map(pair).collect())
    };
    match kind {
        "cancel" => pairs(OrderId::Numeric),
        "cloid" => pairs(|n| OrderId::Client(u128::from(n).to_be_bytes())),
        "long" => Step::Cancel(vec![(args[0].parse().unwrap(), OrderId::Numeric(1)); MAX_CANCELS + 1]),
        "noop" | "old" => Step::Noop,
        "name" => Step::DisplayName(args[0].into()),
        "big" => Step::BigBlocks(Some(args[0] == "true")),
        kind => panic!("step {kind}"),
    }
}

pub(super) fn text(result: &ActionResult) -> String {
    match result {
        ActionResult::Rejected(tag) => format!("refused {tag:#x}"),
        ActionResult::Cancelled(rows) => {
            let row = |row: &Result<u64, CancelError>| if row.is_ok() { " 0x1a2" } else { " 0xc9" };
            format!("rows{}", rows.iter().map(row).collect::<String>())
        }
        ActionResult::Applied | ActionResult::Noop => "done".into(),
        other => panic!("{other:?}"),
    }
}

pub(super) struct Node {
    pub ledgers: Ledgers,
    state: NamedCheckpoint,
    blocks: u64,
}

impl Node {
    pub fn new(state: NamedCheckpoint) -> Self {
        Self { ledgers: state_start::ledgers(&state, [7; 32]).unwrap(), state, blocks: 0 }
    }

    /// One block. The ledgers then go through their stored form, as in a restart.
    fn block(&mut self, (time_ms, sub_ms_ns): (u64, u32), action: Option<&Row>) -> Result<Vec<ActionResult>, String> {
        let planned = |row: &Row| {
            let nonce = if row.kind == "old" { time_ms - 5 * 86_400_000 } else { time_ms };
            Planned {
                context: ActionContext { chain: ChainSelector::Testnet, nonce, vault_address: None, expires_after: None },
                signer: Ok(row.key),
                known_user: true,
                named: None,
                multi_sig: None,
                broadcaster: row.broadcaster,
                step: step(row),
            }
        };
        let plan = Plan { chain: ChainName::Testnet, time_ms, sub_ms_ns, bundles: Vec::new(), actions: action.into_iter().map(planned).collect() };
        self.run(plan)
    }

    pub fn run(&mut self, plan: Plan) -> Result<Vec<ActionResult>, String> {
        plan.check_started(&self.ledgers)?;
        self.blocks += 1;
        let ctx = &self.state.locus.ctx;
        let at = (ctx.height + self.blocks, ctx.round + self.blocks);
        let results = plan.run_with_claims(&mut self.ledgers, at, &mut Vec::new())?;
        self.ledgers = Ledgers::decode(ChainName::Testnet, &self.ledgers.encode()).unwrap();
        Ok(results)
    }

    pub fn after(&self) -> NamedCheckpoint {
        let mut state = self.state.clone();
        let ctx = &state.locus.ctx;
        let (height, round) = (ctx.height + self.blocks, ctx.round + self.blocks);
        state_start::update(&mut state, &self.ledgers, height, round).unwrap();
        // The begin step of #115 also stores the round in two epoch trackers. hl-node does
        // not advance the epochs of the file, and keeps `c_staking` as it was.
        if self.blocks > 0 {
            state.c_staking.stakes.current_round = round;
            state.c_staking.jailed_signers.current_round = round;
        }
        state
    }
}

pub(super) fn sha256(state: &NamedCheckpoint) -> String {
    crate::evm::sha256::sha256(&state.encode().unwrap()).iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn cancels_write_the_files_of_115() {
    let start = decode_named_checkpoint(START).unwrap();
    let mut node = Node::new(start.clone());
    assert!(node.after() == start);
    for (n, row) in rows().iter().filter(|row| row.kind != "scheduled").enumerate() {
        let results = node.block((row.time_ms, 0), Some(row)).unwrap();
        let name = format!("step {n}: {} {}", row.kind, row.args.join(" "));
        assert_eq!(text(&results[0]), row.result, "{name}");
        assert_eq!(sha256(&node.after()), row.sha256, "{name}");
    }
}

/// `steps.tsv` has the effect of `0x2bf9910` alone. Its caller also counts the cancel and clears
/// the time, and a new period moves the guard and sweeps the agents.
#[test]
fn scheduled_cancels_write_the_files_of_115() {
    let start = decode_named_checkpoint(START).unwrap();
    let rows = rows().into_iter().filter(|row| row.kind == "scheduled").collect::<Vec<_>>();
    let mut node = Node::new(start.clone());
    let clock = |ms| schedule_cancel::moment(ms).unwrap();
    for row in &rows {
        let entry = exchange::action_dispatch::schedule_cancel::Entry { fired_count: 3, deadline: Some(clock(row.time_ms)) };
        node.ledgers.scheduled_cancels.entries.insert(row.key, entry);
    }
    node.ledgers.begin_block.bucket_millis = 1;
    for row in &rows {
        node.block((row.time_ms, 0), None).unwrap();
        let entry = node.ledgers.scheduled_cancels.entries[&row.key];
        assert_eq!((entry.fired_count, entry.deadline), (4, None));
        let mut after = node.after();
        after.maps.user_to_scheduled_cancel = start.maps.user_to_scheduled_cancel.clone();
        after.guards = start.guards.clone();
        after.agent_tracker = start.agent_tracker.clone();
        assert_eq!(sha256(&after), row.sha256);
    }
}

/// A deadline is met only from its nanosecond on, and only at the begin of a period.
#[test]
fn a_scheduled_cancel_falls_due_at_its_nanosecond() {
    let start = decode_named_checkpoint(START).unwrap();
    let first = rows()[0].time_ms;
    let deadline = schedule_cancel::precise(first, 500).unwrap();
    // The time of the block, the period, and whether the cancel runs.
    for (at, period, runs) in [((first, 499), 1, false), ((first, 500), 1, true), ((first + 1, 0), 1, true), ((first + 1, 0), 10_000_000_000_000, false)] {
        let mut node = Node::new(start.clone());
        node.ledgers.begin_block.bucket_millis = period;
        let entry = exchange::action_dispatch::schedule_cancel::Entry { fired_count: 0, deadline: Some(deadline) };
        node.ledgers.scheduled_cancels.entries.insert([0x91; 20], entry);
        node.block(at, None).unwrap();
        assert_eq!(node.ledgers.scheduled_cancels.entries[&[0x91; 20]].deadline.is_none(), runs, "{at:?} {period}");
        let after = node.after();
        let changed = after.perp_dexs != start.perp_dexs;
        assert_eq!(changed, runs, "{at:?} {period}");
    }
}

/// Each action has the broadcaster of its own bundle. Any signature gives some address.
/// The first bundle is not from a broadcaster, so the gate refuses it before its actions
/// are looked at (`G/0: D/0 noop | E/0: D/0 noop` of RE-009-i3923-bundle-admission).
#[test]
fn accounts_without_a_row_come_in_with_the_bundle_of_a_broadcaster() {
    use crate::client_block_sync::{decode_signed_action_bundle, encode_signed_action_bundle};

    let mut signature = [0; 65];
    (signature[0], signature[32], signature[64]) = (1, 1, 27);
    let time_ms = rows()[0].time_ms;
    let noop = |nonce| SignedAction {
        signature,
        vault_address: None,
        action: b"\x81\xa4type\xa4noop",
        is_frontend: false,
        nonce,
        expires_after: None,
    };
    let bundles = [vec![noop(time_ms), noop(time_ms + 1)], vec![noop(time_ms + 2)]]
        .map(|actions| encode_signed_action_bundle(&actions, time_ms, |_| signature).unwrap());
    let mut payload = b"HL115CB1".to_vec();
    payload.extend([0; 16]);
    payload.extend((time_ms / 1_000).to_le_bytes());
    payload.extend((time_ms as u32 % 1_000 * 1_000_000).to_le_bytes());
    payload.extend([0; 52]);
    payload.extend((bundles.len() as u64).to_le_bytes());
    for bundle in &bundles {
        payload.extend([0; 32]);
        payload.extend((bundle.len() as u64).to_le_bytes());
        payload.extend(bundle);
    }

    let mut ledgers = Node::new(decode_named_checkpoint(START).unwrap()).ledgers;
    let curve = &verification_primitives().curve;
    let sender = decode_signed_action_bundle(&bundles[1], curve).unwrap().broadcaster;
    ledgers.started.as_mut().unwrap().broadcasters.insert(sender);
    let planned = plan(&payload, ChainName::Testnet, &ledgers).unwrap().unwrap();
    for action in &planned.actions {
        ledgers.spot.user_states.insert(action.signer.unwrap(), BTreeMap::new());
    }
    planned.check_started(&ledgers).unwrap();
    let results = planned.run(&mut ledgers, 1).unwrap();
    assert_eq!(results.iter().map(text).collect::<Vec<_>>(), ["refused 0xc6", "refused 0xc6", "done"]);
}

/// Cancels inside a `multiSig` were not compared, so a block with one is refused.
#[test]
fn a_cancel_inside_a_multi_sig_is_refused() {
    let ledgers = Node::new(decode_named_checkpoint(START).unwrap()).ledgers;
    let time_ms = rows()[0].time_ms;
    for (step, runs) in [(Step::Noop, true), (Step::Cancel(vec![(0, OrderId::Numeric(101))]), false)] {
        let action = Planned {
            context: ActionContext { chain: ChainSelector::Testnet, nonce: time_ms, vault_address: None, expires_after: None },
            signer: Ok([0x23; 20]),
            known_user: true,
            named: None,
            multi_sig: Some(PlannedMultiSig { outer_wire: Vec::new(), inner_index: 0, sig_count: 1, inner_unsupported: None }),
            broadcaster: None,
            step,
        };
        let plan = Plan { chain: ChainName::Testnet, time_ms, sub_ms_ns: 0, bundles: Vec::new(), actions: vec![action] };
        assert_eq!(plan.check_started(&ledgers).is_ok(), runs);
    }
}


fn priority_file(case: &str) -> NamedCheckpoint {
    use node115_abci::state::named_checkpoint_typed::spot::{Entry, PriorityEntry, PriorityKey, PriorityRate};
    use node115_abci::state::state_times::parse_time;

    let mut state = decode_named_checkpoint(START).unwrap();
    let seconds: f64 = match case {
        "live" | "cursor" => 2.0,
        "boundary" | "queue" | "cutoff" => 1.0,
        "expired" => 0.0,
        _ => panic!("unknown priority fixture"),
    };
    state.locus.msc.apw.0 = seconds.to_bits();
    let book = &mut state.perp_dexs.0[0].books.0[0];
    let level = book.halfs[1].levels.iter_mut().find(|(k, _)| k.0.get() == 52_000).unwrap().1;
    level.z = (!matches!(case, "queue" | "cutoff" | "expired")).then_some(4);
    let count = if matches!(case, "queue" | "cutoff") { 4 } else { 2 };
    for (slot, rate) in [(2, 5), (3, 4), (4, 3), (8, 2)].into_iter().take(count) {
        let Entry::Occupied(order) = &mut book.bod.entries[slot] else { panic!("vacant") };
        let rate = PriorityRate(rate);
        order.priority_rate = Some(rate);
        if case != "expired" {
            let key = PriorityKey { rate, oid: order.oid };
            level.priorities.insert(key.clone(), slot as u64);
            let time = parse_time("2024-01-02T03:04:05.678").unwrap();
            level.queue.push(PriorityEntry { time, key });
        }
    }
    if case == "cutoff" {
        level.queue.swap(0, 1);
        for entry in &mut level.queue[1..] {
            entry.time = parse_time("2024-01-02T03:04:05.878").unwrap();
        }
    }
    state
}

#[test]
fn priority_cancels_match_the_complete_state_after_each_restart() {
    let steps = include_str!("../../../../../research/work-items/RE-012-i11358-state-priority-cancel/steps.tsv");
    let mut lines = steps.lines();
    for case in ["live", "boundary", "cursor", "expired", "queue", "cutoff"] {
        let mut node = Node::new(priority_file(case));
        for _ in 0..if case == "live" { 3 } else { 2 } {
            let [scenario, ms, oid, result, digest] = lines.next().unwrap().split('\t').collect::<Vec<_>>().try_into().unwrap();
            assert_eq!(case, scenario);
            let row = Row {
                time_ms: ms.parse().unwrap(), key: address("B"), broadcaster: None, kind: "cancel",
                args: vec![match oid { "102" => "0:102", "103" => "0:103", "104" => "0:104", _ => panic!("oid") }],
                result, sha256: digest,
            };
            let results = node.block((row.time_ms, 0), Some(&row)).unwrap();
            assert_eq!(text(&results[0]), result, "{case} {oid}");
            assert_eq!(sha256(&node.after()), digest, "{case} {oid}");
        }
    }
    assert!(lines.next().is_none());
}


#[test]
fn priority_window_restart_distinguishes_zero_from_unknown() {
    let state = priority_file("live");
    let mut node = Node::new(state);
    let started = node.ledgers.started.as_ref().unwrap();
    let bytes = state_start::Started::encode(Some(started));
    assert_eq!(bytes[0], 1);
    let mut input = &bytes[..];
    let mut restored = state_start::Started::decode(&mut input).unwrap().unwrap();
    assert!(input.is_empty());
    let classes = state_start::Started::encode_classes(Some(started));
    let mut remaining = &classes[..];
    state_start::Started::decode_classes(Some(&mut restored), &mut remaining).unwrap();
    assert!(remaining.is_empty());
    assert_eq!(&restored, started);
    for end in [1, 33, bytes.len() / 2, bytes.len() - 1] {
        assert!(state_start::Started::decode(&mut &bytes[..end]).is_err());
    }
    // A pre-window local ledger can be read but cannot guess an active window.
    node.ledgers.started.as_mut().unwrap().orders.priority_ms = None;
    let stored = node.ledgers.encode();
    node.ledgers = Ledgers::decode(ChainName::Testnet, &stored).unwrap();
    let mut row = rows().remove(0);
    row.args = vec!["0:102"];
    let error = node.block((row.time_ms, 0), Some(&row)).unwrap_err();
    assert!(error.contains("missing priority window"), "{error}");
}


fn priority_spot_file() -> NamedCheckpoint {
    use node115_abci::state::named_checkpoint_typed::spot::{Entry, PriorityEntry, PriorityKey, PriorityRate};
    use node115_abci::state::state_times::parse_time;

    let mut state = priority_file("live");
    let book = &mut state.spot_books.0[0];
    // Equal rates on each side make the order ID decisive.
    for (side, price, slots) in [(0, -49_000, [1, 3]), (1, 60_000, [0, 2])] {
        let level = book.halfs[side].levels.iter_mut().find(|(k, _)| k.0.get() == price).unwrap().1;
        level.z = None;
        for slot in slots {
            let Entry::Occupied(order) = &mut book.bod.entries[slot] else { panic!("vacant") };
            let rate = PriorityRate(5);
            order.priority_rate = Some(rate);
            let key = PriorityKey { rate, oid: order.oid };
            assert_eq!(level.priorities.insert(key.clone(), slot as u64), None);
            let time = parse_time("2024-01-02T03:04:05.678").unwrap();
            level.queue.push(PriorityEntry { time, key });
        }
    }
    state
}

#[test]
fn priority_spot_ids_cloids_and_scheduled_removal_match_the_state_file() {
    let steps = include_str!("../../../../../research/work-items/RE-012-i11358-state-priority-cancel/spot.tsv");
    let mut lines = steps.lines();
    for (group, count) in [("spot", 5), ("due", 2)] {
        let mut node = Node::new(priority_spot_file());
        for _ in 0..count {
            let [case, ms, who, kind, arg, result, digest] =
                lines.next().unwrap().split('\t').collect::<Vec<_>>().try_into().unwrap();
            assert_eq!(group, case);
            let time_ms = ms.parse().unwrap();
            let key = address(who);
            if group == "due" {
                // The oracle calls 0x2bf9910 itself. Keep the schedule and period
                // guard intact so the entire file can be compared unchanged.
                assert_eq!((kind, arg, result), ("scheduled", "-", "done"));
                node.block((time_ms, 0), None).unwrap();
                node.ledgers.started.as_mut().unwrap().orders.cancel_all(&key, time_ms).unwrap();
                node.ledgers = Ledgers::decode(ChainName::Testnet, &node.ledgers.encode()).unwrap();
            } else {
                let row = Row { time_ms, key, broadcaster: None, kind, args: vec![arg], result, sha256: digest };
                let results = node.block((time_ms, 0), Some(&row)).unwrap();
                assert_eq!(text(&results[0]), result);
            }
            assert_eq!(sha256(&node.after()), digest, "{group} {who} {ms}");
        }
    }
    assert!(lines.next().is_none());
}
