#![cfg(target_os = "linux")]
//! Start from a complete state file in the spelling of the #115 writer, execute
//! signed blocks, stop, and go on (`hl_node::state_start`).
//!
//! No file of a real #115 state is in this repository. The one here is synthetic:
//! `populated.rmp` of `RE-009-node115-abci-named-checkpoint` fills every field, and
//! `state` adds the accounts that sign below.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::nested::NestedAction;
use action_wire::user::orders::{Cancel, CancelByCloid, OrderAction};
use action_wire::user::{
    ContainerMode, DataMode, L1Action, SignedAction, UserAction, UserSignedAction,
};
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::checkpoint_root::{Node115RootReport, evm_db_lt_hashes::encode_lt_hashes_sidecar};
use hl_node::engine::{NodeBlock, NodeEngine};
use hl_node::http_server::{http_get, http_post};
use hl_node::state_start::{START_FILE, Use, open_from_state_file, uses, write_state};
use node115_abci::lt_hash::LtHashes;
use node115_abci::state::named_checkpoint_typed::context::Timestamp;
use node115_abci::state::named_checkpoint_typed::exchange::SeqMap;
use node115_abci::state::named_checkpoint_typed::{NamedCheckpoint, decode_named_checkpoint};
use node115_abci::state::state_file::{EXCHANGE_FIELDS, LOCUS_FIELDS, read_state_file};
use node115_abci::state::state_maps::ScheduledCancel;
use node115_abci::state::state_records::User;
use node115_abci::state::state_scalars::{EXCHANGE_SCALARS, Scalar};
use node115_abci::state::state_times::parse_time;
use node115_consensus::verification_primitives;

const POPULATED: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp"
);
/// Orders that #115 placed, and accounts [`OWNER`] and [`DUE`] that have some.
const ORDERS: &[u8] = include_bytes!(
    "../../../research/work-items/RE-012-i11358-state-file-cancels/orders.rmp"
);
const OWNER: Address = [0x23; 20];
const DUE: Address = [0x91; 20];
const MODE: ContainerMode = ContainerMode::Map;
/// 2025-01-01T00:00:00Z.
const NOW: u64 = 1_735_689_600_000;
const APPLIED: ActionResult = ActionResult::Applied;

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-state-start-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn data(&self) -> PathBuf {
        self.0.join("data")
    }

    fn file(&self, bytes: &[u8]) -> PathBuf {
        let path = self.0.join("abci_state.rmp");
        fs::write(&path, bytes).unwrap();
        path
    }

    /// Start or go on from the state file in this directory.
    fn open(&self) -> Result<NodeEngine, String> {
        open_from_state_file(ChainName::Testnet, &self.data(), &self.0.join("abci_state.rmp"))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type Signed = (Vec<u8>, u64);

/// No private key: the signature is fixed, and recovers to some address.
fn signed((action, nonce): &Signed) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction { signature, vault_address: None, action, is_frontend: false, nonce: *nonce, expires_after: None }
}

fn signer(action: &Signed) -> Address {
    let curve = &verification_primitives().curve;
    signed(action).recover_named_signer(ChainSelector::Testnet, curve).unwrap()
}

fn user_signed(action: UserAction<'_>) -> Vec<u8> {
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    let chain = ChainSelector::Testnet;
    UserSignedAction { signature_chain_id_le, chain, action }.encode(MODE, DataMode::Binary).unwrap()
}

fn name(display_name: &str) -> Vec<u8> {
    L1Action::SetDisplayName { display_name }.encode(MODE).unwrap()
}

fn big(on: bool) -> Vec<u8> {
    L1Action::EvmUserModify { using_big_blocks: Some(on) }.encode(MODE).unwrap()
}

/// The actions of the four blocks after the start. The key of the last one is
/// the agent that the third block approves.
fn blocks() -> [Vec<Signed>; 4] {
    let last = (big(true), NOW + 4_000);
    let approve = UserAction::ApproveAgent { agent_address: signer(&last), agent_name: None, nonce: NOW + 3_000 };
    [
        vec![(name("somebody"), NOW + 1_000)],
        vec![(big(true), NOW + 2_000), (big(false), NOW + 2_001)],
        vec![(user_signed(approve), NOW + 3_000)],
        vec![last],
    ]
}

/// One of the accounts that sign, and the member of a multi-sig account.
const MEMBER: Address = [0x44; 20];

/// `populated.rmp` at hardfork 1 and time `NOW`, with the accounts in `known`.
fn state(known: &[Address]) -> NamedCheckpoint {
    let mut state = decode_named_checkpoint(POPULATED).unwrap();
    let ctx = &mut state.locus.ctx;
    ctx.hardfork.version = 1;
    ctx.time = Timestamp { packed_date: packed("2025-01-01"), seconds: 0, nanos: 0 };
    ctx.prev_time = Timestamp { packed_date: packed("2024-12-31"), seconds: 86_399, nanos: 123_456_789 };
    set(&mut state, 13, Scalar::None);
    set(&mut state, 38, Scalar::Bool(true));
    // Nothing that falls due while the blocks run.
    for row in state.maps.user_to_scheduled_cancel.as_mut().unwrap().values_mut() {
        row.t = None;
    }
    let row = state.locus.scl.user_states.0[0].1.clone();
    let mut usage = state.locus.ust.rows[0].1.clone();
    usage.upper_r = 0;
    for user in known {
        state.locus.ust.rows.push((User(*user), usage.clone()));
        state.locus.scl.user_states.0.push((User(*user), row.clone()));
    }
    state
}

fn packed(date: &str) -> i32 {
    parse_time(&format!("{date}T00:00:00")).unwrap().date.packed
}

fn set(state: &mut NamedCheckpoint, index: usize, value: Scalar) {
    let at = EXCHANGE_SCALARS.iter().position(|field| field.index == index).unwrap();
    state.scalars[at] = Some(value);
}

fn known() -> Vec<Address> {
    let blocks = blocks();
    let mut known: Vec<_> = blocks[..3].iter().flatten().map(signer).collect();
    known.push(MEMBER);
    known
}

fn block(engine: &NodeEngine, time_ms: u64, actions: &[Signed]) -> NodeBlock {
    let (height, round) = (engine.latest_height() + 1, engine.latest_round() + 1);
    let actions: Vec<_> = actions.iter().map(signed).collect();
    let tx_payload = encode_payload(time_ms, &actions).unwrap();
    NodeBlock { height, round, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] }
}

fn run(engine: &mut NodeEngine, time_ms: u64, actions: &[Signed]) -> Result<Vec<ActionResult>, String> {
    let block = block(engine, time_ms, actions);
    engine.apply_block(block).map_err(|e| e.to_string())?;
    Ok(engine.last_action_results().to_vec())
}

/// The root that #115 has for this file, with an empty EVM.
fn root_115(file: &[u8]) -> [u8; 32] {
    let state = read_state_file(file).unwrap();
    Node115RootReport::from_state_file_extended_with_evm_lt_hashes(&state, Some(&LtHashes::new()))
        .unwrap()
        .compute_state_root()
        .unwrap()
}

/// The names of the fields whose bytes differ.
fn differing(a: &[u8], b: &[u8]) -> Vec<&'static str> {
    let (a, b) = (read_state_file(a).unwrap(), read_state_file(b).unwrap());
    let exchange = (1..EXCHANGE_FIELDS.len())
        .filter(|&i| a.exchange.fields[i] != b.exchange.fields[i])
        .map(|i| EXCHANGE_FIELDS[i]);
    let locus = (0..LOCUS_FIELDS.len())
        .filter(|&i| a.locus.fields[i] != b.locus.fields[i])
        .map(|i| LOCUS_FIELDS[i]);
    exchange.chain(locus).collect()
}

#[test]
fn blocks_run_on_a_state_file_with_or_without_a_restart() {
    let bytes = state(&known()).encode().unwrap();
    let (whole, parts) = (Dir::new("whole"), Dir::new("parts"));
    whole.file(&bytes);
    parts.file(&bytes);

    let mut engine = whole.open().unwrap();
    let start = decode_named_checkpoint(&bytes).unwrap().locus.ctx;
    assert_eq!((engine.latest_height(), engine.latest_round()), (start.height, start.round));
    // Nothing happened yet, so the file comes back as it was.
    assert_eq!(write_state(&engine, &whole.data()).unwrap(), bytes);

    let mut files = Vec::new();
    for (i, actions) in blocks().iter().enumerate() {
        let time = NOW + 1_000 * (i as u64 + 1);
        let results = run(&mut engine, time, actions).unwrap();
        assert_eq!(results, vec![APPLIED; actions.len()], "block {i}");

        // The other node stops after each block.
        let mut other = parts.open().unwrap();
        run(&mut other, time, actions).unwrap();
        other.persist_checkpoint().unwrap();
        drop(other);
        let other = parts.open().unwrap();
        assert_eq!(other.abci_state_root(), engine.abci_state_root());
        let file = write_state(&engine, &whole.data()).unwrap();
        assert_eq!(write_state(&other, &parts.data()).unwrap(), file);
        assert_eq!(root_115(&file), root_115(&write_state(&other, &parts.data()).unwrap()));
        files.push(file);
    }

    let before = decode_named_checkpoint(&bytes).unwrap();
    let after = decode_named_checkpoint(files.last().unwrap()).unwrap();
    let [first, second, third, fourth] = blocks();
    let user = |action: &Signed| User(signer(action));
    let ctx = &after.locus.ctx;
    assert_eq!((ctx.height, ctx.round), (start.height + 4, start.round + 4));
    let clock = |seconds| Timestamp { packed_date: packed("2025-01-01"), seconds, nanos: 0 };
    assert_eq!((ctx.time, ctx.prev_time), (clock(4), clock(3)));
    let one = decode_named_checkpoint(&files[0]).unwrap().locus.ctx;
    assert_eq!((one.time, one.prev_time), (clock(1), start.time));
    assert_eq!(after.locus.ctr.tn, before.locus.ctr.tn + 5);
    assert_eq!(after.locus.ctr.vn, before.locus.ctr.vn + 5);
    assert_eq!(after.maps.user_to_display_name.as_ref().unwrap()[&user(&first[0])], "somebody");
    let evm = after.maps.user_to_evm_state.as_ref().unwrap();
    assert!(evm[&user(&second[0])].b);
    // A row also for the choice that is the default.
    assert!(!evm[&user(&second[1])].b);
    // The agent acted for its owner, who has the row and the charge.
    let (agent, owner) = (user(&fourth[0]), user(&third[0]));
    assert!(evm[&owner].b && !evm.contains_key(&agent));
    let agents = &after.agent_tracker;
    assert!(agents.agent_to_user.0.contains(&(agent, owner)));
    assert!(agents.address_to_nonce_set.0.contains(&(agent, BTreeSet::from([NOW + 4_000]))));
    let usage = |user| after.locus.ust.rows.iter().find(|row| row.0 == user).map(|row| row.1.upper_r);
    assert_eq!((usage(owner), usage(agent)), (Some(2), None));

    // Every field that differs is one of those that blocks advance.
    let mut expected: Vec<_> = ["agent_tracker", "user_to_display_name", "user_to_evm_state", "ctx", "ust", "ctr"].into();
    let changed = differing(&bytes, files.last().unwrap());
    let guard = changed.contains(&"begin_block_logic_guard");
    if guard {
        expected.insert(2, "begin_block_logic_guard");
        // The last HLP cancel of the file is a year old.
        expected.splice(1..1, ["post_only_until_time", "post_only_until_height"]);
    }
    assert_eq!(changed, expected);
    let advanced: BTreeSet<_> = uses().filter(|row| row.2 == Use::Advanced).map(|row| row.1).collect();
    assert!(changed.iter().all(|field| advanced.contains(field)));
    assert_eq!(uses().count(), 58 + 16);
    assert_ne!(root_115(&bytes), root_115(files.last().unwrap()));
}

#[test]
fn the_state_file_decides_what_an_action_does() {
    // Each row changes the state, and names the result of `setDisplayName`.
    let action = (name("somebody"), NOW + 1_000);
    let user = signer(&action);
    type Change = fn(&mut NamedCheckpoint, User);
    let rows: [(&str, Change, ActionResult); 6] = [
        ("as it is", |_, _| {}, APPLIED),
        ("used nonce", |s, u| s.agent_tracker.address_to_nonce_set.0.push((u, BTreeSet::from([NOW + 1_000]))), ActionResult::Rejected(0xcd)),
        ("restricted", |s, u| drop(s.locus.qus.insert(u)), ActionResult::Rejected(0x120)),
        ("name in use", |s, _| drop(s.maps.user_to_display_name.as_mut().unwrap().insert(User(MEMBER), "somebody".into())), ActionResult::Rejected(0xe4)),
        ("only a perpetual account", |s, u| {
            let states = &mut s.locus.scl.user_states.0;
            states.retain(|row| row.0 != u);
            let houses = &mut s.locus.cls.0;
            let states = &mut houses.last_mut().unwrap().user_states.user_to_state;
            let row = states.0[0].1.clone();
            states.0.push((u, row));
        }, APPLIED),
        ("multi-sig", |s, u| {
            let users = s.trackers.multi_sig_tracker.as_mut().unwrap();
            let row = users.values().next().unwrap().clone();
            users.insert(u, row);
        }, ActionResult::Rejected(0x124)),
    ];
    for (label, change, expected) in rows {
        let dir = Dir::new("decides");
        let mut state = state(&[user, MEMBER]);
        change(&mut state, User(user));
        dir.file(&state.encode().unwrap());
        let mut engine = dir.open().unwrap();
        let results = run(&mut engine, NOW + 1_000, std::slice::from_ref(&action)).unwrap();
        assert_eq!(results, [expected], "{label}");
    }

    // Without the EVM nobody chooses a lane.
    let action = (big(true), NOW + 1_000);
    let dir = Dir::new("no-evm");
    let mut state = state(&[signer(&action)]);
    set(&mut state, 38, Scalar::Bool(false));
    dir.file(&state.encode().unwrap());
    let mut engine = dir.open().unwrap();
    assert_eq!(run(&mut engine, NOW + 1_000, &[action]).unwrap(), [ActionResult::Rejected(0x92)]);
}

#[test]
fn blocks_that_need_more_of_the_state_are_refused() {
    let dir = Dir::new("refuse");
    let dust = NestedAction::SpotUserToggleDusting { opt_out: true }.encode(MODE).unwrap();
    let named = UserAction::ApproveAgent { agent_address: [9; 20], agent_name: Some("bot"), nonce: NOW + 1_000 };
    let good = (name("somebody"), NOW + 1_000);
    let mut start = state(&[signer(&good)]);
    dir.file(&start.encode().unwrap());
    let mut engine = dir.open().unwrap();
    let root = engine.abci_state_root();
    let refused = |engine: &mut NodeEngine, block: NodeBlock, text: &str| {
        let error = engine.apply_block(block).unwrap_err().to_string();
        assert!(error.contains(text), "{error}");
        assert_eq!(engine.abci_state_root(), root);
    };
    for action in [dust, user_signed(named)] {
        let block = block(&engine, NOW + 1_000, &[good.clone(), (action, NOW + 1_000)]);
        refused(&mut engine, block, "action 1: it needs more of the state file");
    }
    let mut opaque = block(&engine, NOW + 1_000, &[]);
    opaque.tx_payload = vec![1];
    refused(&mut engine, opaque, "opaque bytes");
    let early = block(&engine, NOW, std::slice::from_ref(&good));
    refused(&mut engine, early, "not after that of the state");
    assert_eq!(run(&mut engine, NOW + 1_000, &[good]).unwrap(), [APPLIED]);

    // The assets of other DEXes and of outcomes.
    let other = (cancel(100_000, 1), NOW + 2_000);
    start.agent_tracker.agent_to_user.0.push((User(signer(&other)), User(signer(&(name("somebody"), NOW + 1_000)))));
    let dir = Dir::new("other");
    dir.file(&start.encode().unwrap());
    let mut engine = dir.open().unwrap();
    let error = run(&mut engine, NOW + 2_000, &[other]).unwrap_err();
    assert!(error.contains("an order of another DEX or of an outcome"), "{error}");
}

fn cancel(asset: u32, oid: u64) -> Vec<u8> {
    OrderAction::Cancel { cancels: vec![Cancel { asset, oid }], f: false }.encode(MODE).unwrap()
}

#[test]
fn orders_of_a_state_file_are_cancelled_with_or_without_a_restart() {
    let mut start = decode_named_checkpoint(ORDERS).unwrap();
    let time = |ms: u64| 1_704_164_645_678 + ms;
    let by_id = OrderAction::CancelByCloid {
        cancels: vec![CancelByCloid { asset: 10_000, cloid: 1u128.to_be_bytes() }],
        f: false,
    };
    let blocks = [
        vec![(cancel(0, 101), time(1_000)), (cancel(0, 101), time(1_001))],
        vec![(by_id.encode(MODE).unwrap(), time(2_000))],
        // The orders of `DUE` go before the actions of this block.
        vec![(cancel(0, 102), time(3_000))],
    ];
    set(&mut start, 13, Scalar::None);
    start.locus.ctx.hardfork.version = 1;
    let agents = &mut start.agent_tracker;
    for action in blocks.iter().flatten() {
        agents.agent_to_user.0.push((User(signer(action)), User(OWNER)));
    }
    let schedule = start.maps.user_to_scheduled_cancel.as_mut().unwrap();
    schedule.clear();
    let due = parse_time("2024-01-02T03:04:08").unwrap();
    schedule.insert(User(DUE), ScheduledCancel { t: Some(due), n: 1 });
    let guard = start.guards.bucket.iter_mut().flatten().find(|guard| guard.bucket_millis.get() == 10_000_000_000_000);
    guard.unwrap().bucket_millis = 1.try_into().unwrap();

    let bytes = start.encode().unwrap();
    let (whole, parts) = (Dir::new("orders"), Dir::new("orders-parts"));
    whole.file(&bytes);
    parts.file(&bytes);
    let mut engine = whole.open().unwrap();
    assert_eq!(write_state(&engine, &whole.data()).unwrap(), bytes);
    let expected = [vec![Ok(101), Err(())], vec![Ok(120)], vec![Ok(102)]];
    let mut last = Vec::new();
    for (i, (actions, expected)) in blocks.iter().zip(expected).enumerate() {
        let results = run(&mut engine, time(1_100 * (i as u64 + 1)), actions).unwrap();
        let rows: Vec<_> = results
            .into_iter()
            .map(|result| match result {
                ActionResult::Cancelled(rows) if rows.len() == 1 => rows[0].clone().map_err(drop),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(rows, expected, "block {i}");
        let mut other = parts.open().unwrap();
        run(&mut other, time(1_100 * (i as u64 + 1)), actions).unwrap();
        other.persist_checkpoint().unwrap();
        drop(other);
        let other = parts.open().unwrap();
        assert_eq!(other.abci_state_root(), engine.abci_state_root());
        last = write_state(&engine, &whole.data()).unwrap();
        assert_eq!(write_state(&other, &parts.data()).unwrap(), last);
        let after = decode_named_checkpoint(&last).unwrap();
        let mut books = after.perp_dexs.0[0].books.0.iter().chain(&after.spot_books.0);
        // `DUE` has orders until the last block.
        assert_eq!(books.any(|book| book.user_states.contains_key(&User(DUE))), i < 2, "block {i}");
    }
    let after = decode_named_checkpoint(&last).unwrap();
    let schedule = &after.maps.user_to_scheduled_cancel.as_ref().unwrap()[&User(DUE)];
    assert_eq!(schedule, &ScheduledCancel { t: None, n: 2 });
    assert_eq!(after.locus.ctr.tc, start.locus.ctr.tc + 4);
    assert_eq!(after.locus.ctr.sc, start.locus.ctr.sc + 3);
    let changed = differing(&bytes, &last);
    let advanced: BTreeSet<_> = uses().filter(|row| row.2 == Use::Advanced).map(|row| row.1).collect();
    assert!(changed.iter().all(|field| advanced.contains(field)), "{changed:?}");
    for field in ["perp_dexs", "spot_books", "user_to_scheduled_cancel", "cls", "scl", "ust", "uaR", "ctr"] {
        assert!(changed.contains(&field), "{field}: {changed:?}");
    }
}

#[test]
fn only_a_complete_file_of_this_chain_starts_a_new_directory() {
    let bytes = state(&known()).encode().unwrap();
    let dir = Dir::new("refused-files");
    let other = {
        let mut other = state(&known());
        other.locus.pdl ^= true;
        other.encode().unwrap()
    };
    let mut twisted = state(&known());
    twisted.sub_account_tracker.sub_account_to_master = SeqMap(Vec::new());
    for (bytes, text) in [
        (&bytes[..bytes.len() - 1], ""),
        (&[&bytes[..], &[0]].concat(), ""),
        (&twisted.encode().unwrap(), "the two maps of sub_account_tracker differ"),
    ] {
        dir.file(bytes);
        let error = dir.open().err().unwrap();
        assert!(error.contains(text), "{error}");
        assert!(!dir.data().join(START_FILE).exists());
    }
    let file = dir.file(&bytes);
    let error = open_from_state_file(ChainName::Mainnet, &dir.0.join("main"), &file).err().unwrap();
    assert!(error.contains("a state of Testnet, not of Mainnet"), "{error}");

    let mut engine = dir.open().unwrap();
    run(&mut engine, NOW + 1_000, &[]).unwrap();
    engine.persist_checkpoint().unwrap();
    drop(engine);
    dir.file(&other);
    assert!(dir.open().err().unwrap().contains("started from another state file"));
    dir.file(&bytes);
    let engine = dir.open().unwrap();
    // A directory with blocks of its own takes no state file.
    let own = Dir::new("own");
    own.file(&bytes);
    let mut mine = NodeEngine::open_or_restore(ChainName::Testnet, &own.data()).unwrap();
    let block = NodeBlock { height: 1, round: 1, proposer_id: 0, tx_payload: vec![1], evm_kvs_writes: vec![] };
    mine.apply_block(block).unwrap();
    mine.persist_checkpoint().unwrap();
    assert!(write_state(&mine, &own.data()).is_err());
    drop(mine);
    assert!(own.open().err().unwrap().contains("already has a state"));
    assert!(!own.data().join(START_FILE).exists());

    // The copy in the directory belongs to the state.
    let copy = dir.data().join(START_FILE);
    fs::write(&copy, &other).unwrap();
    assert!(write_state(&engine, &dir.data()).unwrap_err().contains("its digest is"));
}

fn ip(node: u8) -> Ipv4Addr {
    let [_, _, high, low] = std::process::id().to_be_bytes();
    Ipv4Addr::new(127, high | 0x80, low, node)
}

fn command(dir: &Dir, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hl-node"));
    command.current_dir(&dir.0).env("HOME", &dir.0).args(["--chain", "Testnet"]).args(args);
    command
}

struct Node {
    child: Child,
    lines: Receiver<String>,
    http: SocketAddr,
}

impl Node {
    fn start(dir: &Dir, more: &[&str]) -> Self {
        let args = ["run-non-validator", "--abci-state", "abci_state.rmp", "--data-dir", "data", "--http-bind", "127.0.0.1:0"];
        let mut child = command(dir, &args).args(more).stdout(Stdio::piped()).spawn().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap()).lines();
        let (send, lines) = channel();
        thread::spawn(move || out.map_while(Result::ok).try_for_each(|line| send.send(line)));
        let mut node = Self { child, lines, http: ([127, 0, 0, 1], 0).into() };
        let ready = node.wait_for("serving: bind=");
        node.http = ready.split("bind=").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
        node
    }

    fn wait_for(&self, text: &str) -> String {
        loop {
            let line = self.lines.recv_timeout(Duration::from_secs(60)).expect(text);
            if line.contains(text) {
                return line;
            }
        }
    }

    fn reaches(&self, height: u64, root: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let health = http_get(self.http, "/health").unwrap().body;
            if health.contains(&format!("\"height\":{height},")) {
                assert!(health.contains(root), "{health}");
                return;
            }
            assert!(Instant::now() < deadline, "height {height} not reached: {health}");
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Node {
    /// SIGKILL
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn ok(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn the_program_starts_from_a_state_file_follows_a_peer_stops_and_goes_on() {
    let bytes = state(&known()).encode().unwrap();
    let height = decode_named_checkpoint(&bytes).unwrap().locus.ctx.height;
    let (leader, follower) = (Dir::new("leader"), Dir::new("follower"));
    leader.file(&bytes);
    follower.file(&bytes);
    let fill = |from: usize, to: usize| {
        let mut engine = leader.open().unwrap();
        for (i, actions) in blocks().iter().enumerate().take(to).skip(from) {
            run(&mut engine, NOW + 1_000 * (i as u64 + 1), actions).unwrap();
        }
        engine.persist_checkpoint().unwrap();
        engine.abci_state_root_hex()
    };
    let (listen, peers) = (ip(41).to_string(), ip(41).to_string());
    let follow = ["--loopback-peers", peers.as_str()];

    let root = fill(0, 2);
    let first = Node::start(&leader, &["--loopback-listen", &listen]);
    let node = Node::start(&follower, &follow);
    node.reaches(height + 2, &root);
    drop((first, node));

    let root = fill(2, 3);
    let first = Node::start(&leader, &["--loopback-listen", &listen]);
    let node = Node::start(&follower, &follow);
    node.reaches(height + 3, &root);
    drop(first);
    // This time it stops in order.
    http_post(node.http, "/shutdown", "").unwrap();
    node.wait_for("shutdown complete");
    drop(node);

    let root = fill(3, 4);
    let _first = Node::start(&leader, &["--loopback-listen", &listen]);
    let node = Node::start(&follower, &follow);
    node.reaches(height + 4, &root);
    drop(node);

    // The state file of the follower is that of a run without a stop.
    let whole = Dir::new("uninterrupted");
    whole.file(&bytes);
    let mut engine = whole.open().unwrap();
    for (i, actions) in blocks().iter().enumerate() {
        run(&mut engine, NOW + 1_000 * (i as u64 + 1), actions).unwrap();
    }
    let expected = write_state(&engine, &whole.data()).unwrap();
    ok(command(&follower, &["translate-abci-state", "data", "after.rmp"]).output().unwrap());
    assert_eq!(fs::read(follower.0.join("after.rmp")).unwrap(), expected);

    // `check-reachability` gives the #115 root of the file, with an empty EVM.
    fs::write(follower.0.join("lt_hashes.json"), encode_lt_hashes_sidecar(&LtHashes::new()).unwrap()).unwrap();
    let text = ok(command(&follower, &["check-reachability", "after.rmp"]).output().unwrap());
    let hex: String = root_115(&expected).iter().map(|b| format!("{b:02x}")).collect();
    assert!(text.contains("extended_inputs=59/59 locus_inputs=16/16") && text.contains(&hex), "{text}");

    // Replies from a part of the state could be wrong.
    let args = ["run-non-validator", "--data-dir", "data", "--http-bind", "127.0.0.1:0", "--serve-info"];
    let output = command(&follower, &args).output().unwrap();
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    assert!(Path::new(&follower.data()).join(START_FILE).exists());
}

#[test]
fn named_spot_metadata_and_pair_visibility_survive_a_restart() {
    use hl_node::http_server::{HttpServerConfig, LocalHttpServer};
    use node115_abci::state::named_checkpoint_typed::spot_clearing::metadata::TokenId;
    use node115_abci::state::state_trackers::Spot;
    use std::sync::{Arc, RwLock};

    const REPLIES: &str = include_str!(
        "../../../research/work-items/RE-012-i11361-named-spot-meta/replies.tsv"
    );
    let cases = [
        "two", "optional", "noncanonical", "listed", "unlisted", "absent", "other", "tree",
        "twice", "duo", "quote", "utd", "tto", "outcome", "second", "max",
        "duplicate", "missing", "changed", "bad-market", "bad-token",
    ];
    for case in cases {
        let dir = Dir::new(&format!("spot-meta-{case}"));
        let mut state = decode_named_checkpoint(ORDERS).unwrap();
        let meta = &mut state.locus.scl.meta;
        if matches!(case, "two" | "optional" | "noncanonical" | "duplicate" | "missing" | "changed") {
            state.spot_books.0.clear();
            meta.spot_infos.clear();
            for info in &mut meta.token_infos {
                info.spots.clear();
            }
        }
        let ranges = &mut state.trackers.hyperliquidity.as_mut().unwrap().spot_to_range;
        if matches!(case, "listed" | "unlisted" | "absent" | "other" | "tree") {
            meta.token_infos[0].spots.clear();
        }
        if matches!(case, "duo" | "quote") {
            let mut pair = meta.spot_infos[0].clone();
            pair.tokens = (0, 1);
            meta.spot_infos.push(pair);
            meta.token_infos[0].spots = vec![Spot(1)];
            meta.token_infos[1].spots = vec![Spot(1), Spot(0)];
        }
        match case {
            "unlisted" => meta.token_infos[1].spots.clear(),
            "absent" | "quote" => ranges.clear(),
            "other" => *ranges = [(Spot(1), None)].into(),
            "tree" => *ranges = (0..65).map(|i| (Spot(i), None)).collect(),
            "utd" => { meta.outr.utd.insert(1); }
            "tto" | "outcome" | "second" | "max" => {
                let linked = if case == "max" { u64::MAX } else { 1 };
                meta.outr.tto.0 = vec![(1, linked)];
                if case != "tto" {
                    let alternate = decode_named_checkpoint(include_bytes!(
                        "../../../research/work-items/RE-009-node115-abci-named-checkpoint/alternate.rmp"
                    )).unwrap();
                    let mut sides = alternate.locus.scl.meta.outr.ots;
                    sides.0[0].0 = linked;
                    if case == "outcome" {
                        sides.0[0].1.sides.0.token = 1;
                    } else {
                        sides.0[0].1.sides.1.token = 1;
                    }
                    meta.outr.ots = sides;
                }
            }
            "bad-market" => meta.token_infos[0].spots = vec![Spot(5)],
            "bad-token" => meta.spot_infos[0].tokens.1 = 9,
            _ => {}
        }
        meta.canonical_tokens2 = vec![1];
        // Deliberately give the smaller ID to the second token.
        let first = TokenId(std::array::from_fn(|i| 17 + i as u8));
        let second = TokenId(std::array::from_fn(|i| i as u8));
        meta.token_id_to_token = [(second, 1), (first, 0)].into();
        meta.token_infos[0].spec.name = "USDZ".into();
        if matches!(case, "optional" | "noncanonical") {
            let other = &mut meta.token_infos[1];
            other.deployer = None;
            other.full_name = None;
            other.evm_contract = None;
            other.deployer_trading_fee_share = 0;
        }
        match case {
            "noncanonical" => {
                meta.canonical_tokens2.clear();
                meta.token_infos[0].deployer_trading_fee_share = 12345;
                meta.token_infos[1].spec.name = "Test\"Coin".into();
            }
            "duplicate" => { meta.token_id_to_token.insert(second, 0); }
            "missing" => { meta.token_id_to_token.remove(&second); }
            _ => {}
        }
        let bytes = state.encode().unwrap();
        dir.file(&bytes);
        drop(dir.open().unwrap());
        let engine = dir.open().unwrap();
        if case == "changed" {
            fs::write(dir.data().join(START_FILE), ORDERS).unwrap();
        }
        let config = HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: false,
        };
        let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
        for debug in [false, true] {
            let request = format!(r#"{{"type":"spotMeta","includeDebugDetails":{debug}}}"#);
            let reply = http_post(server.local_addr(), "/info", &request).unwrap();
            if matches!(case, "duplicate" | "missing" | "changed" | "bad-market" | "bad-token") {
                assert_eq!(reply.status_code, 500, "{case}");
            } else {
                let key = format!("{case}\t{}\t", u8::from(debug));
                let expected = REPLIES.lines().find_map(|row| row.strip_prefix(&key)).unwrap();
                assert_eq!(reply.status_code, 200, "{case}");
                assert_eq!(reply.body, expected, "{case}, debug {debug}");
            }
        }
        server.stop();
    }
}

#[test]
fn named_interest_history_survives_restart_and_preserves_absence() {
    use hl_node::http_server::{HttpServerConfig, LocalHttpServer};
    use node115_abci::state::named_checkpoint_typed::spot_clearing::{Day, metadata::Aqav2DayHistory};
    use node115_abci::state::state_maps::Wei;
    use node115_abci::state::state_trackers::Float;
    use std::sync::{Arc, RwLock};

    const BODIES: &str = include_str!(
        "../../../research/work-items/RE-012-i11361-interest-reply/bodies.tsv"
    );
    const NAMED: &str = include_str!(
        "../../../research/work-items/RE-012-i11361-named-spot-meta/interest.tsv"
    );
    let day = |date: &str, supply, rate: f64, interest, active| {
        (Day::parse(date).unwrap(), Aqav2DayHistory {
            s: Wei(supply), r: Float(rate.to_bits()), i: Wei(interest), a: active,
        })
    };
    for case in ["example", "empty", "rounding", "pair", "ring-20", "ring-21",
                 "ring-64", "tree-65", "changed", "named", "disabled", "utd", "tto", "outcome", "bad-token"] {
        let dir = Dir::new(&format!("interest-{case}"));
        let mut state = decode_named_checkpoint(ORDERS).unwrap();
        let meta = &mut state.locus.scl.meta;
        let mut info = meta.ta2.remove(&1).unwrap();
        let precision = &mut meta.token_infos[1].spec.wei_decimals.0;
        let original = *precision;
        *precision = 6;
        info.history = match case {
            "empty" => Default::default(),
            "rounding" => {
                *precision = 25;
                [day("2024-02-29", 1_500_000_000_000_000, 0.04, 500_000_000_000_000, true)].into()
            }
            "pair" => [
                day("2024-03-01", 19, 0.25, 42, true),
                day("2024-02-29", 2_000_000, 0.125, 300, false),
            ].into(),
            name @ ("ring-20" | "ring-21" | "ring-64" | "tree-65") => {
                *precision = 8;
                let n: u32 = name.split_once('-').unwrap().1.parse().unwrap();
                (0..n).rev().map(|i| {
                    let date = chrono::NaiveDate::from_yo_opt(2024, i + 1).unwrap();
                    day(&date.to_string(), i.into(), 0.125, 2 * u64::from(i), i % 2 == 1)
                }).collect()
            }
            "named" | "disabled" | "utd" | "tto" | "outcome" | "bad-token" => {
                *precision = original;
                info.history
            }
            _ => [day("2024-03-09", 5_000_000_000_000, 0.045, 616_430_000, true)].into(),
        };
        let token = if case == "bad-token" { 9 } else { 1 };
        match case {
            "disabled" => info.ie = false,
            "utd" => { meta.outr.utd.insert(1); }
            "tto" | "outcome" => {
                meta.outr.tto.0 = vec![(1, 1)];
                if case == "outcome" {
                    let alt = decode_named_checkpoint(include_bytes!(
                        "../../../research/work-items/RE-009-node115-abci-named-checkpoint/alternate.rmp"
                    )).unwrap();
                    meta.outr.ots = alt.locus.scl.meta.outr.ots;
                    meta.outr.ots.0[0].0 = 1;
                    meta.outr.ots.0[0].1.sides.0.token = 1;
                }
            }
            _ => {}
        }
        meta.ta2.insert(token, info);
        let bytes = state.encode().unwrap();
        dir.file(&bytes);
        drop(dir.open().unwrap());
        let engine = dir.open().unwrap();
        let config = HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: false,
        };
        let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
        let request = |n: u64| {
            let body = format!(r#"{{"type":"aqav2InterestHistory","token":{n}}}"#);
            http_post(server.local_addr(), "/info", &body).unwrap()
        };
        if case == "changed" {
            fs::write(dir.data().join(START_FILE), ORDERS).unwrap();
            assert_eq!(request(1).status_code, 500);
            fs::write(dir.data().join(START_FILE), &bytes).unwrap();
        }
        let reply = request(token);
        let key = if case == "changed" { "example" } else { case };
        let expected = NAMED.lines().chain(BODIES.lines()).filter_map(|line| line.split_once('\t'))
            .find_map(|(k, body)| (k == key).then_some(body)).unwrap();
        assert_eq!(reply.status_code, 200, "{case}");
        assert_eq!(reply.body, expected, "{case}");
        let absent = request(0);
        assert_eq!(absent.status_code, 200);
        assert_eq!(absent.body, "null");
        server.stop();
    }
}

#[test]
fn named_gossip_auctions_follow_the_block_clock_after_restart() {
    use hl_node::http_server::{HttpServerConfig, LocalHttpServer};
    use std::sync::{Arc, RwLock};

    const REPLIES: &str = include_str!(
        "../../../research/work-items/RE-012-i11361-named-spot-meta/auctions.tsv"
    );
    let expected = |case: &str| REPLIES.lines().filter_map(|s| s.split_once('\t'))
        .find_map(|(key, body)| (key == case).then_some(body)).unwrap();
    for case in ["empty", "nil", "rows", "active", "swap", "future", "five", "before-half",
                 "at-half", "precision", "missing-token", "overflow", "advance"] {
        let dir = Dir::new(&format!("gossip-auction-{case}"));
        let mut state = decode_named_checkpoint(ORDERS).unwrap();
        let auctions = &mut state.priority_tracker.gpa;
        let rows = auctions.as_mut().unwrap();
        for (i, row) in rows.iter_mut().enumerate() {
            let a = &mut row.auction.0;
            a.token = i as u64;
            if case != "rows" {
                a.bucket_guard.bucket_millis = 1000.try_into().unwrap();
                a.bucket_guard.last_bucket = 1_704_164_645 + u64::from(case == "future");
                a.start_gas_wei = 5_000_000_000 * (1 + i as u64);
                a.min_gas = 1_000_000;
            }
            if case == "swap" {
                std::mem::swap(&mut row.pw, &mut row.cw);
            }
        }
        match case {
            "nil" => *auctions = None,
            "empty" => rows.clear(),
            "five" => {
                rows.extend_from_within(..);
                rows.push(rows[0].clone());
            }
            "before-half" => state.locus.ctx.time.nanos = 678_499_999,
            "at-half" => state.locus.ctx.time.nanos = 678_500_000,
            "precision" => state.locus.scl.meta.token_infos[1].spec.wei_decimals.0 = 6,
            "missing-token" => rows[1].auction.0.token = 2,
            "overflow" => rows[0].auction.0.bucket_guard.last_bucket = u64::MAX,
            "advance" => {
                // Admit an empty block with no unrelated deadlines in this fixture.
                set(&mut state, 13, Scalar::None);
                state.locus.ctx.hardfork.version = 1;
                state.maps.user_to_scheduled_cancel.as_mut().unwrap().clear();
                let guard = state.guards.bucket.iter_mut().flatten()
                    .find(|g| g.bucket_millis.get() == 10_000_000_000_000).unwrap();
                guard.bucket_millis = 1.try_into().unwrap();
            }
            _ => {}
        }
        dir.file(&state.encode().unwrap());
        drop(dir.open().unwrap());
        let engine = Arc::new(RwLock::new(dir.open().unwrap()));
        let config = HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: false,
        };
        let server = LocalHttpServer::start(engine.clone(), config).unwrap();
        let request = || http_post(server.local_addr(), "/info", r#"{"type":"gossipPriorityAuctionStatus"}"#).unwrap();
        let reply = request();
        if matches!(case, "missing-token" | "overflow") {
            assert_eq!(reply.status_code, 500, "{case}");
        } else {
            assert_eq!(reply.status_code, 200, "{case}");
            let key = if case == "advance" { "active" } else { case };
            assert_eq!(reply.body, expected(key), "{case}");
        }
        if case == "advance" {
            let mut live = engine.write().unwrap();
            run(&mut live, 1_704_164_645_800, &[]).unwrap();
            live.persist_checkpoint().unwrap();
            drop(live);
            let later = request();
            assert_eq!(later.status_code, 200);
            assert_ne!(reply.body, later.body);
            assert_eq!(later.body, expected("later"));
        }
        server.stop();
        if case == "advance" {
            drop(engine);
            let server = LocalHttpServer::start(Arc::new(RwLock::new(dir.open().unwrap())), config).unwrap();
            let later = http_post(server.local_addr(), "/info", r#"{"type":"gossipPriorityAuctionStatus"}"#).unwrap();
            assert_eq!(later.status_code, 200);
            assert_eq!(later.body, expected("later"));
            server.stop();
        }
    }
}
