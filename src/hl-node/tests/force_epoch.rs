//! `ForceIncreaseEpochAction` (arm 9, `0x2399040`) in signed blocks, between
//! publishing begin blocks and bridge deposit votes: the cold addresses of
//! the selected epoch sign, the summed delegations weigh, a forced epoch is
//! selected at once and its bridge signature round opens (`0x36c8780` ->
//! `0x3688f90`). The signatures are the public r = s = 1 rows of
//! `RE-010-node115-force-epoch/vectors.tsv`; no private key is used.

use std::num::NonZeroU64;

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::nested::{DepositVote, EthEvent, EthId, NestedAction, Signature, ValidatorSignature};
use action_wire::user::{ContainerMode, SignedAction};
use clearinghouse::margin_user_state::MarginTier;
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use exchange::perp_trade_limits::TradeTier;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine};
use hl_node::l1_validators::{Profile, ValidatorStore};
use hl_node::perp_ledger::PerpMarket;
use node115_consensus::verification_primitives;
use node115_staking::snapshot_publication::{Member, Moment};

const VECTORS: &str = include_str!("../../../research/work-items/RE-010-node115-force-epoch/vectors.tsv");
/// 2025-01-01T00:00:00Z, the first instant of a day.
const NOW: u64 = 1_735_689_600_000;
const DAY: u64 = 86_400_000;
const USER: Address = [0x42; 20];
const APPLIED: ActionResult = ActionResult::Applied;
/// The epoch and nonce of the vectors that are signed here.
const EPOCH: u64 = 9;
const NONCE: u64 = 17;

fn rejected(tag: u16) -> ActionResult {
    ActionResult::Rejected(tag)
}

fn hex20(text: &str) -> Address {
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

/// The addresses that r = s = 1 recovers to with parity 0 and 1, for the
/// testnet mode byte (2), epoch 9 and nonce 17.
fn recovered() -> (Address, Address) {
    let row = VECTORS.lines().map(|line| line.split('\t').collect::<Vec<_>>()).find(|c| c[..3] == ["2", "9", "17"]);
    let row = row.unwrap();
    (hex20(row[5]), hex20(row[6]))
}

/// The outer signature is fixed and recovers to some address.
fn signed(action: &[u8], nonce: u64) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction { signature, vault_address: None, action, is_frontend: false, nonce, expires_after: None }
}

fn signer(action: &[u8], nonce: u64) -> Address {
    let curve = &verification_primitives().curve;
    signed(action, nonce).recover_named_signer(ChainSelector::Testnet, curve).unwrap()
}

/// Rows of (validator key byte, parity), each signed with r = s = 1.
fn force(rows: &[(u8, u8)], epoch: u64, nonce: u64) -> Vec<u8> {
    let row = |&(key, parity): &(u8, u8)| {
        let mut signature = [0; 65];
        (signature[0], signature[32], signature[64]) = (1, 1, parity);
        ValidatorSignature { validator: [key; 32], signature: Signature(signature) }
    };
    let validators_and_signatures = rows.iter().map(row).collect();
    NestedAction::ForceIncreaseEpoch { validators_and_signatures, new_active_epoch: epoch, nonce }
        .encode(ContainerMode::Map)
        .unwrap()
}

fn vote(usd: u64) -> Vec<u8> {
    let eth_id = EthId { b: 100, t: 5, event: EthEvent::Deposit, i: 1, hash: [9; 32] };
    NestedAction::VoteEthDeposit(DepositVote { user: USER, usd, eth_id }).encode(ContainerMode::Map).unwrap()
}

fn run(engine: &mut NodeEngine, actions: &[(&[u8], u64)], time_ms: u64) -> Vec<ActionResult> {
    let height = engine.latest_height() + 1;
    let actions: Vec<_> = actions.iter().map(|(action, nonce)| signed(action, *nonce)).collect();
    let tx_payload = encode_payload(time_ms, &actions).unwrap();
    let block = NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
    engine.apply_block(block).unwrap();
    engine.last_action_results().to_vec()
}

struct Dir(std::path::PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-force-epoch-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    fn open(&self) -> NodeEngine {
        NodeEngine::open_or_restore(ChainName::Testnet, &self.0).unwrap()
    }

    fn restart(&self, engine: NodeEngine) -> NodeEngine {
        let root = engine.abci_state_root();
        engine.persist_checkpoint().unwrap();
        drop(engine);
        let engine = self.open();
        assert_eq!(engine.abci_state_root(), root);
        engine
    }

    /// USDC, one market, and begin-block work each second.
    fn start(&self) -> NodeEngine {
        let mut engine = self.open();
        engine.register_spot_token(SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 });
        let mut perps = engine.perps_mut();
        perps.markets.push(PerpMarket {
            name: "ABC".into(),
            sz_decimals: 2,
            margin_table: 50,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        let margin = MarginTier { lower_bound: 0, max_leverage: 10, maintenance_deduction: 0 };
        perps.margin_tables.insert(50, vec![TradeTier { margin, cap: None }]);
        perps.price_band = 0.25;
        drop(perps);
        engine.begin_block_guard_mut().bucket_millis = 1_000;
        engine
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Members from (key byte, hot signer, cold address, stakes).
fn members(rows: &[(u8, Address, Address, &[u64])]) -> ValidatorStore {
    let member = |&(key, signer, cold, stakes): &(u8, Address, Address, &[u64])| {
        let stakes = stakes.iter().enumerate().map(|(i, &stake)| ([0xd0 + i as u8; 20], stake)).collect();
        ([key; 32], Member { signer, other: Profile { cold, stakes } })
    };
    ValidatorStore {
        history: Default::default(),
        active: rows.iter().map(member).collect(),
        moment: Moment { packed_date: 0, seconds: 0, nanos: 0 },
        period: NonZeroU64::new(86_400).unwrap(),
        selected_epoch: 0,
        next_epoch: 1,
    }
}

fn rounds(engine: &NodeEngine) -> Vec<u64> {
    engine.bridge2_state().validator_set_signatures.keys().copied().collect()
}

#[test]
fn cold_keys_force_an_epoch_that_votes_at_once_and_opens_its_round() {
    let (even, odd) = recovered();
    let dir = Dir::new("sequence");
    let mut engine = dir.start();
    let body = vote(7_000_000);
    let forced = force(&[(1, 0)], EPOCH, NONCE);
    let refused = run_err(&mut engine, &[(&forced, NOW)], NOW);
    assert_eq!(refused, "block refused: action 0: ForceIncreaseEpochAction is not implemented");

    // Key 1 has 150 + 60 of 310 delegated, just above two thirds; key 2 has 100.
    let hot = [signer(&body, NOW), signer(&body, NOW + 1)];
    engine.l1_validators_mut().store =
        Some(members(&[(1, hot[0], even, &[150, 60]), (2, hot[1], odd, &[100])]));
    // The block publishes epoch 1 first, selects it (testnet bootstraps) and
    // opens its round.
    let attempts = [
        force(&[(2, 1)], EPOCH, NONCE),                  // 100 of 310
        force(&[(1, 1)], EPOCH, NONCE),                  // recovers the cold address of key 2
        force(&[(3, 0)], EPOCH, NONCE),                  // no key 3
        force(&[(1, 0)], 0x0ccc_cccc_cccc_cccc, NONCE),  // too large, before any recovery
        force(&[(1, 0)], 1, NONCE),                      // below the next epoch, 2
        force(&[(2, 1), (2, 1)], EPOCH, NONCE),          // a repeated key counts once
    ];
    let actions: Vec<_> = attempts.iter().enumerate().map(|(n, body)| (&body[..], NOW + 10 + n as u64)).collect();
    let tags = [0x9d, 0x12e, 0x98, 0x154, 0x9c, 0x9d].map(rejected);
    assert_eq!(run(&mut engine, &actions, NOW), tags);
    let store = engine.l1_validators().store.clone().unwrap();
    assert_eq!((store.selected_epoch, store.next_epoch, rounds(&engine)), (1, 2, vec![1]));

    // A new set is active from the next day. Its snapshot (epoch 2) is
    // published and its round opened, but epoch 1 stays selected, so its
    // members cannot vote.
    let later = NOW + DAY;
    let new = [signer(&body, later + 1), signer(&body, later + 3)];
    engine.l1_validators_mut().store.as_mut().unwrap().active =
        members(&[(5, new[0], [0x55; 20], &[1]), (6, new[1], [0x66; 20], &[3])]).active;
    let mut engine = dir.restart(engine);
    assert_eq!(run(&mut engine, &[(&body, later + 1)], later), [rejected(0x2b)]);
    let store = engine.l1_validators().store.clone().unwrap();
    assert_eq!((store.selected_epoch, store.next_epoch, rounds(&engine)), (1, 3, vec![1, 2]));
    let day2 = store.moment;

    // Key 1 alone forces epoch 9: the snapshot is the active set, the moment
    // moves one period, and epoch 9 is selected with its round opened. The
    // new set votes in the same block and credits the deposit.
    let actions = [(&forced[..], later + 2), (&body[..], later + 3)];
    assert_eq!(run(&mut engine, &actions, later), [APPLIED, APPLIED]);
    let store = engine.l1_validators().store.clone().unwrap();
    assert_eq!((store.selected_epoch, store.next_epoch, rounds(&engine)), (EPOCH, EPOCH + 1, vec![1, 2, EPOCH]));
    assert_eq!(store.history.keys().copied().collect::<Vec<_>>(), [1, 2, EPOCH]);
    assert_eq!(store.history[&EPOCH].members, store.active);
    // 2025-01-02 is ordinal 2; one period later is ordinal 3 (`0x36c9417..0x36c9527`).
    // Only the year and ordinal are compared: the calendar arithmetic of #115
    // sets the four low flag bits, which the block clock here leaves zero.
    assert_eq!(store.history[&EPOCH].moment, day2);
    let date = |moment: Moment| (moment.packed_date >> 4, moment.seconds, moment.nanos);
    assert_eq!(date(store.moment), ((day2.packed_date >> 4) + 1, day2.seconds, day2.nanos));
    assert_eq!(engine.perps_mut().balances.get(&USER).copied(), Some(7_000_000));
    assert_eq!(engine.bridge2_state().bal, 7_000_000);

    // The same request again is below the next epoch now.
    let mut engine = dir.restart(engine);
    assert_eq!(run(&mut engine, &[(&forced, later + 4)], later), [rejected(0x9c)]);
    assert_eq!(engine.l1_validators().store.as_ref().unwrap().selected_epoch, EPOCH);
}

/// Without the selected snapshot, `0x36c93c0` reads none of the request and
/// publishes the stored next epoch (`0x36c9636`), which then opens its round.
#[test]
fn without_a_selected_snapshot_any_request_publishes_the_next_epoch() {
    let (even, _) = recovered();
    let dir = Dir::new("missing");
    let mut engine = dir.start();
    engine.l1_validators_mut().store = Some(members(&[(1, [0x11; 20], even, &[1])]));
    // No begin-block publication in this block.
    engine.begin_block_guard_mut().last_bucket = u64::MAX;
    let garbage = force(&[(7, 2)], u64::MAX, u64::MAX);
    assert_eq!(run(&mut engine, &[(&garbage, NOW)], NOW), [APPLIED]);
    let store = engine.l1_validators().store.clone().unwrap();
    // The publication bootstraps (testnet), so the published epoch is selected.
    assert_eq!((store.history.keys().copied().collect::<Vec<_>>(), store.selected_epoch, store.next_epoch), (vec![1], 1, 2));
    assert_eq!(rounds(&engine), [1]);
}

fn run_err(engine: &mut NodeEngine, actions: &[(&[u8], u64)], time_ms: u64) -> String {
    let height = engine.latest_height() + 1;
    let actions: Vec<_> = actions.iter().map(|(action, nonce)| signed(action, *nonce)).collect();
    let tx_payload = encode_payload(time_ms, &actions).unwrap();
    let block = NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
    engine.apply_block(block).unwrap_err().to_string()
}
