//! Votes on a bridge deposit in signed blocks credit the user, as `0x283cc50`,
//! `0x285eb90` and `0x2c00e90` do in #115. Votes on a withdrawal finish it, as
//! `0x44d7b10` does.

use std::num::NonZeroU64;
use std::sync::{Arc, RwLock};

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::nested::{DepositVote, EthEvent, EthId, NestedAction, Signature};
use action_wire::user::{ContainerMode, DataMode, L1Action, SignedAction, UserAction, UserSignedAction};
use clearinghouse::margin_user_state::MarginTier;
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use exchange::perp_trade_limits::TradeTier;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::l1_validators::{Profile, ValidatorStore};
use hl_node::perp_ledger::PerpMarket;
use node115_consensus::verification_primitives;
use node115_staking::snapshot_publication::{Member, Moment};

/// 2025-01-01T00:00:00Z, the first instant of a day.
const NOW: u64 = 1_735_689_600_000;
const DAY: u64 = 86_400_000;
const USER: Address = [0x42; 20];
const KNOWN: Address = [0x43; 20];
const APPLIED: ActionResult = ActionResult::Applied;

fn rejected(tag: u16) -> ActionResult {
    ActionResult::Rejected(tag)
}

/// No private key: the signature is fixed, and recovers to some address.
fn signed(action: &[u8], nonce: u64) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction { signature, vault_address: None, action, is_frontend: false, nonce, expires_after: None }
}

fn signer(action: &[u8], nonce: u64) -> Address {
    let curve = &verification_primitives().curve;
    signed(action, nonce).recover_named_signer(ChainSelector::Testnet, curve).unwrap()
}

fn report(user: Address, usd: u64, block: u64) -> DepositVote {
    DepositVote { user, usd, eth_id: EthId { b: block, t: 5, event: EthEvent::Deposit, i: 1, hash: [9; 32] } }
}

fn vote(user: Address, usd: u64, block: u64) -> Vec<u8> {
    NestedAction::VoteEthDeposit(report(user, usd, block)).encode(ContainerMode::Map).unwrap()
}

fn member_vote(user: Address, usd: u64, block: u64) -> Vec<u8> {
    NestedAction::L1ValidatorVoteBridgeDeposit(report(user, usd, block)).encode(ContainerMode::Map).unwrap()
}

fn send(to: &Address, amount: &str) -> Vec<u8> {
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    let action = UserAction::UsdSend { destination: &format_hex_20(to), amount, time: NOW };
    UserSignedAction { signature_chain_id_le, chain: ChainSelector::Testnet, action }
        .encode(ContainerMode::Map, DataMode::Binary)
        .unwrap()
}

fn run(engine: &mut NodeEngine, actions: &[(&[u8], u64)], time_ms: u64) -> Result<Vec<ActionResult>, String> {
    let height = engine.latest_height() + 1;
    let actions: Vec<_> = actions.iter().map(|(action, nonce)| signed(action, *nonce)).collect();
    let tx_payload = encode_payload(time_ms, &actions).unwrap();
    let block = NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
    engine.apply_block(block).map_err(|error| error.to_string())?;
    Ok(engine.last_action_results().to_vec())
}

struct Dir(std::path::PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-deposit-{label}-{}", std::process::id()));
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

/// A store with daily epochs that has not published a snapshot yet.
fn store(signers: &[(Address, u64)]) -> ValidatorStore {
    let member = |(index, &(signer, stake))| {
        let other = Profile { cold: [0xcc; 20], stakes: [([0xdd; 20], stake)].into() };
        ([index as u8 + 1; 32], Member { signer, other })
    };
    ValidatorStore {
        history: Default::default(),
        active: signers.iter().enumerate().map(member).collect(),
        moment: Moment { packed_date: 0, seconds: 0, nanos: 0 },
        period: NonZeroU64::new(86_400).unwrap(),
        selected_epoch: 0,
        next_epoch: 1,
    }
}

fn balance(engine: &mut NodeEngine, user: Address) -> Option<i64> {
    engine.perps_mut().balances.get(&user).copied()
}

#[test]
fn a_quorum_of_validators_credits_a_deposit() {
    let dir = Dir::new("quorum");
    let mut engine = dir.start();
    let body = vote(USER, 7_000_000, 100);
    let refused = run(&mut engine, &[(&body, NOW)], NOW).unwrap_err();
    assert_eq!(refused, "block refused: action 0: VoteEthDepositAction is not implemented");

    let by = |n| (&body[..], NOW + n);
    let signers: Vec<_> = (0..3).map(|n| (signer(&body, NOW + n), 100)).collect();
    engine.l1_validators_mut().store = Some(store(&signers));
    // The block publishes the first snapshot before its actions. 200 of 300 is
    // no quorum, and the fourth signer is no validator.
    assert_eq!(run(&mut engine, &[by(0), by(1), by(3)], NOW).unwrap(), [APPLIED, APPLIED, rejected(0x2b)]);
    assert_eq!(engine.l1_validators().store.as_ref().unwrap().selected_epoch, 1);
    assert_eq!((balance(&mut engine, USER), engine.bridge2_state().bal), (None, 0));

    let mut engine = dir.restart(engine);
    assert_eq!(engine.cum_ledger_cents(&USER), Some(0));
    assert_eq!(run(&mut engine, &[by(2)], NOW).unwrap(), [APPLIED]);
    assert_eq!((balance(&mut engine, USER), engine.bridge2_state().bal), (Some(7_000_000), 7_000_000));
    assert_eq!(engine.cum_ledger_cents(&USER), Some(700));
    assert!(engine.l1_validators().unpaid.contains(&USER));

    // A late vote for the same deposit counts for nothing, and another amount is refused.
    let mut engine = dir.restart(engine);
    let other = vote(USER, 7_000_001, 100);
    let late = [signer(&other, NOW), signer(&body, NOW + 4), signer(&body, NOW + 5)];
    engine.l1_validators_mut().store = Some(store(&late.map(|signer| (signer, 1))));
    engine.bridge2_state_mut().dvpd = 86_401.0;
    run(&mut engine, &[], NOW + DAY).unwrap();
    assert_eq!(run(&mut engine, &[(&other, NOW), by(4)], NOW + DAY).unwrap(), [rejected(0x2e), APPLIED]);
    // The next begin block settles the deposit. Nobody has reported it then, so its own vote is refused too.
    assert_eq!(run(&mut engine, &[by(5)], NOW + DAY + 1_000).unwrap(), [rejected(0x2e)]);
    assert_eq!(balance(&mut engine, USER), Some(7_000_000));
}

#[test]
fn small_deposits_stay_and_known_users_are_not_marked() {
    let dir = Dir::new("small");
    let mut engine = dir.start();
    engine.perps_mut().balances.insert(KNOWN, 1);
    let bodies = [vote(USER, 4_999_999, 100), vote(KNOWN, 5_000_000, 101)];
    let signers: Vec<_> = bodies.iter().map(|body| signer(body, NOW)).collect();
    for (body, signer) in bodies.iter().zip(signers) {
        engine.l1_validators_mut().store = Some(store(&[(signer, 1), ([1; 20], 0), ([2; 20], 0)]));
        // Only the first of the blocks at one time publishes.
        engine.begin_block_guard_mut().last_bucket = 0;
        assert_eq!(run(&mut engine, &[(body, NOW)], NOW).unwrap(), [APPLIED]);
    }
    assert_eq!((balance(&mut engine, USER), balance(&mut engine, KNOWN)), (None, Some(5_000_001)));
    assert_eq!(engine.bridge2_state().bal, 5_000_000);
    assert_eq!(engine.bridge2_state().finished_deposits_data.len(), 2);
    assert!(engine.l1_validators().unpaid.is_empty());
}

#[test]
fn members_vote_with_their_accounts() {
    let dir = Dir::new("members");
    let mut engine = dir.start();
    let (body, member) = (vote(USER, 5_000_000, 100), member_vote(USER, 5_000_000, 100));
    let by = signer(&member, NOW);
    engine.l1_validators_mut().store = Some(store(&[(signer(&body, NOW), 1), ([1; 20], 0), ([2; 20], 0)]));
    engine.bridge2_state_mut().eth_id_to_deposit_votes.member_fraction = 0.5;
    // Unlike a validator, a member needs an account.
    let tag = node115_staking::STATUS_UNKNOWN_USER;
    assert_eq!(run(&mut engine, &[(&member, NOW)], NOW).unwrap(), [rejected(tag)]);
    engine.perps_mut().balances.insert(by, 0);
    assert_eq!(run(&mut engine, &[(&member, NOW)], NOW).unwrap(), [rejected(0x2c)]);
    engine.l1_validators_mut().members.insert(by);
    assert_eq!(run(&mut engine, &[(&body, NOW)], NOW).unwrap(), [APPLIED]);
    assert_eq!(balance(&mut engine, USER), None);
    assert_eq!(run(&mut engine, &[(&member, NOW + 1)], NOW).unwrap(), [rejected(tag)]);
    let again = signer(&member, NOW + 2);
    engine.perps_mut().balances.insert(again, 0);
    engine.l1_validators_mut().members = [again].into();
    assert_eq!(run(&mut engine, &[(&member, NOW + 2)], NOW).unwrap(), [APPLIED]);
    assert_eq!(balance(&mut engine, USER), Some(5_000_000));
}

/// The first send of an account that a deposit made has a fee, also if the
/// other account exists. `activation_fee.rs` has where it goes.
#[test]
fn a_deposited_account_owes_the_fee() {
    let dir = Dir::new("fee");
    let mut engine = dir.start();
    engine.perps_mut().balances.insert(KNOWN, 0);
    let body = send(&KNOWN, "1.5");
    let from = signer(&body, NOW);
    let deposit = vote(from, 6_000_000, 100);
    engine.l1_validators_mut().store = Some(store(&[(signer(&deposit, NOW), 1), ([1; 20], 0), ([2; 20], 0)]));
    assert_eq!(run(&mut engine, &[(&deposit, NOW)], NOW).unwrap(), [APPLIED]);
    let mut engine = dir.restart(engine);
    assert_eq!(run(&mut engine, &[(&body, NOW)], NOW).unwrap(), [APPLIED]);
    assert_eq!((balance(&mut engine, from), balance(&mut engine, KNOWN)), (Some(4_500_000), Some(500_000)));
    // The only validator with stake gets all of it, so nothing is left for the fee routes.
    assert_eq!(balance(&mut engine, signer(&deposit, NOW)), Some(1_000_000));
    assert!(engine.l1_validators().unpaid.is_empty());
}

#[test]
fn votes_are_refused_with_the_tags_of_node_115() {
    let dir = Dir::new("tags");
    let mut engine = dir.start();
    engine.bridge2_state_mut().last_pruned_deposit_block_number = 100;
    let mut event = report(USER, 5_000_000, 101);
    event.eth_id.event = EthEvent::RequestedWithdrawal;
    let event = NestedAction::VoteEthDeposit(event).encode(ContainerMode::Map).unwrap();
    let bodies =
        [(vote(USER, 0x0ccc_cccc_cccc_cccc, 101), 0x154), (event, 0x39), (vote(USER, 5_000_000, 100), 0x2f)];
    // No snapshot is selected before the first one is published.
    engine.l1_validators_mut().store = Some(store(&[]));
    engine.begin_block_guard_mut().last_bucket = u64::MAX;
    assert_eq!(run(&mut engine, &[(&bodies[0].0, NOW)], NOW).unwrap(), [rejected(0x9b)]);
    let signers: Vec<_> = bodies.iter().map(|(body, _)| (signer(body, NOW + 1), 1)).collect();
    engine.l1_validators_mut().store = Some(store(&signers));
    engine.begin_block_guard_mut().last_bucket = 0;
    let actions: Vec<_> = bodies.iter().map(|(body, _)| (&body[..], NOW + 1)).collect();
    let tags: Vec<_> = bodies.iter().map(|(_, tag)| rejected(*tag)).collect();
    assert_eq!(run(&mut engine, &actions, NOW).unwrap(), tags);
    assert!(engine.bridge2_state().eth_id_to_deposit_votes.entries.is_empty());
}

/// Later snapshots are stored, but only a forced epoch selects one of them.
#[test]
fn a_later_snapshot_does_not_vote() {
    let dir = Dir::new("later");
    let mut engine = dir.start();
    let body = vote(USER, 5_000_000, 100);
    let (first, second) = (signer(&body, NOW), signer(&body, NOW + 1));
    engine.l1_validators_mut().store = Some(store(&[(first, 1)]));
    run(&mut engine, &[], NOW).unwrap();
    engine.l1_validators_mut().store.as_mut().unwrap().active = store(&[(second, 1)]).active;
    let votes = [(&body[..], NOW + 1), (&body[..], NOW)];
    assert_eq!(run(&mut engine, &votes, NOW + DAY).unwrap(), [rejected(0x2b), APPLIED]);
    let validators = engine.l1_validators().store.as_ref().unwrap();
    assert_eq!((validators.history.len(), validators.selected_epoch, validators.next_epoch), (2, 1, 3));
    assert_eq!(balance(&mut engine, USER), Some(5_000_000));
}

/// What `userRateLimit` says that the user has used.
fn charged(dir: &Dir, user: Address) -> u64 {
    let config = HttpServerConfig { bind_addr: ([127, 0, 0, 1], 0).into(), serve_info: true, serve_evm_rpc: false };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(dir.open())), config).unwrap();
    let body = format!(r#"{{"type":"userRateLimit","user":"{}"}}"#, format_hex_20(&user));
    let reply = http_post(server.local_addr(), "/info", &body).unwrap().body;
    server.stop();
    let used = reply.split("\"nRequestsUsed\":").nth(1).unwrap();
    used.split(',').next().unwrap().parse().unwrap()
}

/// `0x54c03d3` in the begin-block work: when `dvpd` seconds have passed since a deposit finished,
/// its votes go, each member gets its count, and each member that voted gets back two units of the
/// weight that its actions were charged.
#[test]
fn a_later_begin_block_settles_a_deposit() {
    let dir = Dir::new("settled");
    let mut engine = dir.start();
    let body = vote(USER, 5_000_000, 100);
    let votes = [member_vote(USER, 5_000_000, 100), member_vote(USER, 5_000_000, 101), member_vote(USER, 5_000_000, 102)];
    // The three votes of one key would need one nonce, so each has its own key and account.
    let [voter, second, third] = votes.each_ref().map(|vote| signer(vote, NOW));
    let idle = [0x77; 20];
    let gone = [0x78; 20];
    for user in [voter, second, third] {
        engine.perps_mut().balances.insert(user, 0);
    }
    engine.l1_validators_mut().members = [voter, second, third, idle].into();
    engine.l1_validators_mut().store = Some(store(&[(signer(&body, NOW), 1), ([1; 20], 0), ([2; 20], 0)]));
    let mut bridge = engine.bridge2_state_mut();
    (bridge.eth_id_to_deposit_votes.member_fraction, bridge.dvpd) = (0.2, 1.5);
    bridge.dvs.insert(gone, Default::default());
    drop(bridge);

    assert_eq!(run(&mut engine, &[(&votes[0], NOW), (&body, NOW)], NOW).unwrap(), [APPLIED, APPLIED]);
    assert_eq!(balance(&mut engine, USER), Some(5_000_000));
    // The begin block of the vote dropped the address that is no member.
    let state = engine.bridge2_state();
    assert_eq!((state.dvp.len(), state.dvs.len(), state.lfd), (1, 0, None));
    assert_eq!(state.eth_id_to_deposit_votes.entries.len(), 1);
    engine.persist_checkpoint().unwrap();
    drop(engine);
    assert_eq!(charged(&dir, voter), 1);

    // One second is too early. The bucket of the third second is the next one after 1.5 s.
    let mut engine = dir.open();
    run(&mut engine, &[], NOW + 1_499).unwrap();
    assert_eq!(engine.bridge2_state().dvp.len(), 1);
    run(&mut engine, &[], NOW + 1_999).unwrap();
    assert_eq!(engine.bridge2_state().dvp.len(), 1, "still the period of 1 s");
    run(&mut engine, &[], NOW + 2_000).unwrap();
    let state = engine.bridge2_state();
    assert!(state.dvp.is_empty() && state.eth_id_to_deposit_votes.entries.is_empty());
    let finished = state.lfd.expect("the time of the deposit");
    assert_eq!((finished.secs, finished.nanos), (0, 0));
    let counts: Vec<_> = state.dvs.iter().map(|(who, row)| (*who, row.nv, row.ne, row.ms)).collect();
    let mut expected = [(voter, 1, 1, None), (second, 0, 1, Some(finished)), (third, 0, 1, Some(finished)), (idle, 0, 1, Some(finished))];
    expected.sort();
    assert_eq!(counts, expected);
    engine.persist_checkpoint().unwrap();
    drop(engine);
    assert_eq!(charged(&dir, voter), 0, "2 off 1 stops at 0");
}

fn finalized(usd: u64, hash: u8) -> Vec<u8> {
    L1Action::VoteEthFinalizedWithdrawal { user: USER, destination: KNOWN, nonce: 7, usd, eth_tx_hash: [hash; 32] }
        .encode(ContainerMode::Map)
        .unwrap()
}

fn contract_signature(usd: u64) -> Vec<u8> {
    let signature = Signature(signed(&[], 0).signature);
    NestedAction::ValidatorSignWithdrawal { user: USER, destination: KNOWN, usd, nonce: 7, signature }
        .encode(ContainerMode::Map)
        .unwrap()
}

#[test]
fn a_quorum_of_validators_finishes_a_withdrawal() {
    let dir = Dir::new("finalized");
    let mut engine = dir.start();
    let (body, other) = (finalized(900, 1), finalized(900, 2));
    let refused = run(&mut engine, &[(&body, NOW)], NOW).unwrap_err();
    assert_eq!(refused, "block refused: action 0: VoteEthFinalizedWithdrawalAction is not implemented");

    // The first validator votes for the one transaction, the next two for the
    // other, and the last for the first again.
    let casts = [(&body, 0), (&other, 1), (&other, 2), (&body, 3)].map(|(body, n)| (&body[..], NOW + n));
    let signers: Vec<_> = casts.iter().map(|&(body, nonce)| (signer(body, nonce), 100)).collect();
    engine.l1_validators_mut().store = Some(store(&signers));
    assert_eq!(run(&mut engine, &casts[..1], NOW).unwrap(), [rejected(0x94)]);
    engine.bridge2_state_mut().bal = 1_000;
    engine.bridge2_state_mut().request_withdrawal(USER, KNOWN, 900, 7).unwrap();
    assert_eq!(run(&mut engine, &casts[1..], NOW).unwrap(), [APPLIED, APPLIED, APPLIED]);
    // Three of four voted, but not for the same transaction.
    assert_eq!(engine.bridge2_state().pending_withdrawals.len(), 1);

    // The first validator gets a new signer, who votes for the other one too.
    let mut engine = dir.restart(engine);
    let by = signer(&other, NOW + 4);
    let mut validators = engine.l1_validators_mut();
    let epoch = validators.store.as_mut().unwrap().history.get_mut(&1).unwrap();
    epoch.members.get_mut(&[1; 32]).unwrap().signer = by;
    drop(validators);
    assert_eq!(run(&mut engine, &[(&other, NOW + 4)], NOW).unwrap(), [APPLIED]);
    let bridge = engine.bridge2_state();
    assert!(bridge.pending_withdrawals.is_empty() && bridge.withdrawal_finalized_votes.is_empty());
    assert_eq!((bridge.finished_withdrawal_to_time.len(), bridge.bal), (1, 100));
    let engine = dir.restart(engine);
    assert_eq!(engine.bridge2_state().finished_withdrawal_to_time.len(), 1);
}

/// A signature for the contract that belongs to somebody else is refused.
/// `withdrawal_votes.rs` has accepted ones.
#[test]
fn contract_signatures_are_checked_in_blocks() {
    let dir = Dir::new("contract");
    let mut engine = dir.start();
    let bodies = [contract_signature(900), contract_signature(0x0ccc_cccc_cccc_cccc)];
    let signers: Vec<_> = bodies.iter().map(|body| (signer(body, NOW), 1)).collect();
    engine.l1_validators_mut().store = Some(store(&signers));
    engine.bridge2_state_mut().bal = 1_000;
    engine.bridge2_state_mut().request_withdrawal(USER, KNOWN, 900, 7).unwrap();
    let before = engine.bridge2_state().clone();
    let actions = [(&bodies[0][..], NOW), (&bodies[1][..], NOW)];
    assert_eq!(run(&mut engine, &actions, NOW).unwrap(), [rejected(0x12e), rejected(0x154)]);
    // The block published epoch 1 of the store, and its begin block opened the
    // bridge round of that epoch (`0x2bdf8f0` -> `0x36c8780` -> `0x3688f90`).
    // The refused signatures changed nothing else.
    let mut after = engine.bridge2_state().clone();
    assert_eq!(after.validator_set_signatures.remove(&1), Some(bridge::SignatureRound::default()));
    assert_eq!(after, before);
}

/// RE-011 #3917. Finalization selects the published set at 0x44d80da.
/// The two open votes stay keyed by validator key across the change of signer.
#[test]
fn open_bridge_votes_use_the_selected_epoch_after_publication_and_restart() {
    use action_wire::user::nested::{ValidatorProfile, ValidatorSet};

    for extra in [0, 1] {
        let dir = Dir::new("bridge-epoch");
        let mut engine = dir.start();
        let mut signature_chain_id_le = [0; 32];
        signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
        let to = format_hex_20(&KNOWN);
        let action = UserAction::Withdraw { destination: &to, amount: "2.5", time: NOW };
        let withdraw = UserSignedAction { signature_chain_id_le, chain: ChainSelector::Testnet, action }
            .encode(ContainerMode::Map, DataMode::Binary)
            .unwrap();
        let user = signer(&withdraw, NOW);
        let nonce = NOW * 1_000;
        let usd = 1_500_000;
        let deposit = vote(USER, 7_000_000, 100);
        let finish =
            L1Action::VoteEthFinalizedWithdrawal { user, destination: KNOWN, nonce, usd, eth_tx_hash: [1; 32] }
                .encode(ContainerMode::Map)
                .unwrap();
        let signature = Signature(signed(&[], 0).signature);
        let wrong_withdraw = NestedAction::ValidatorSignWithdrawal { user, destination: KNOWN, usd, nonce, signature }
            .encode(ContainerMode::Map)
            .unwrap();

        // Key 1 voted for the deposit and will now vote for the withdrawal.
        // Key 2 does the reverse. Neither new signer is in epoch 1.
        let next = [(signer(&finish, NOW + 8), 33), (signer(&deposit, NOW + 9), 33 + extra), (KNOWN, 33 - extra)];
        let profiles =
            next.iter().map(|&(first, value)| ValidatorProfile { first, second: [0xcc; 20], value }).collect();
        let validator_set = ValidatorSet { epoch: 2, profiles };
        let wrong_set = NestedAction::SignValidatorSetUpdate {
            validator_set: validator_set.clone(),
            signature: Signature(signed(&[], 0).signature),
        }
        .encode(ContainerMode::Map)
        .unwrap();
        let select =
            NestedAction::VoteEthFinalizedValidatorSetUpdate(validator_set).encode(ContainerMode::Map).unwrap();
        let mut validators = store(&[
            (signer(&deposit, NOW + 1), 10),
            (signer(&finish, NOW + 2), 10),
            (signer(&select, NOW + 3), 100),
            (signer(&wrong_withdraw, NOW + 4), 2),
            (signer(&wrong_set, NOW + 5), 2),
            (signer(&deposit, NOW + 6), 1),
        ]);
        validators.period = NonZeroU64::new(1).unwrap();
        engine.l1_validators_mut().store = Some(validators);
        engine.perps_mut().balances.insert(user, 3_000_000);
        *engine.withdraw_fee_mut() = Some(1_000_000);
        engine.bridge2_state_mut().bal = 10_000_000;
        assert_eq!(
            run(&mut engine, &[(&withdraw, NOW), (&deposit, NOW + 1), (&finish, NOW + 2)], NOW).unwrap(),
            [APPLIED, APPLIED, APPLIED]
        );
        assert_eq!(balance(&mut engine, user), Some(500_000));
        assert_eq!(engine.bridge2_state().bal, 8_500_000);
        assert_eq!(engine.bridge2_state().pending_withdrawals.len(), 1);
        assert_eq!(balance(&mut engine, USER), None);

        // Publication opens round 2. Both old validators can still reach
        // recovery, but the fixed inner signature belongs to neither.
        engine.l1_validators_mut().store.as_mut().unwrap().active = store(&next).active;
        let at = NOW + 1_000;
        assert_eq!(
            run(&mut engine, &[(&wrong_withdraw, NOW + 4), (&wrong_set, NOW + 5)], at).unwrap(),
            [rejected(0x12e), rejected(0x12e)]
        );
        assert_eq!(engine.l1_validators().store.as_ref().unwrap().selected_epoch, 1);
        assert_eq!(engine.bridge2_state().validator_set_signatures[&2], bridge::SignatureRound::default());
        let mut engine = dir.restart(engine);
        assert_eq!(
            run(&mut engine, &[(&select, NOW + 3), (&deposit, NOW + 6)], at).unwrap(),
            [APPLIED, rejected(0x2b)]
        );
        assert_eq!(engine.l1_validators().store.as_ref().unwrap().selected_epoch, 2);
        assert!(!engine.bridge2_state().validator_set_signatures.contains_key(&1));

        let mut engine = dir.restart(engine);
        {
            let state = engine.bridge2_state();
            let report = state.eth_id_to_deposit_votes.entries.values().next().unwrap();
            assert_eq!(report.decided, None);
            assert_eq!(report.votes.values().next().unwrap().validators, [[1; 32]].into());
            let votes = state.withdrawal_finalized_votes.values().next().unwrap();
            assert_eq!(votes[&[1; 32]], [[2; 32]].into());
        }
        assert_eq!(run(&mut engine, &[(&finish, NOW + 8), (&deposit, NOW + 9)], at).unwrap(), [APPLIED, APPLIED]);
        // 0x422e25f is strict. Both actions apply, but only 67/99 decides.
        let mut engine = dir.restart(engine);
        let decided = extra == 1;
        assert_eq!(balance(&mut engine, USER), decided.then_some(7_000_000));
        let state = engine.bridge2_state();
        assert_eq!(state.bal, if decided { 15_500_000 } else { 8_500_000 });
        assert_eq!(state.pending_withdrawals.is_empty(), decided);
        assert_eq!(state.withdrawal_finalized_votes.is_empty(), decided);
        assert_eq!(state.finished_withdrawal_to_time.len(), usize::from(decided));
        assert_eq!(state.finished_deposits_data.len(), usize::from(decided));
        let report = state.eth_id_to_deposit_votes.entries.values().next().unwrap();
        assert_eq!(report.decided.is_some(), decided);
        let both = [[1; 32], [2; 32]].into();
        assert_eq!(report.votes.values().next().unwrap().validators, both);
        if !decided {
            let votes = state.withdrawal_finalized_votes.values().next().unwrap();
            assert_eq!(votes[&[1; 32]], both);
        }
    }
}
