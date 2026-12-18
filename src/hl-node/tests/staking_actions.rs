//! Staking deposits, and withdrawals up to their payout to the spot balance.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::{ContainerMode, DataMode, SignedAction, UserAction, UserSignedAction};
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{EngineError, NodeBlock, NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use node115_consensus::verification_primitives;
use node115_staking::delegation::{ActiveValidatorStake, UserDelegation, ValidatorDelegationInfo};
use node115_staking::jailing::JailingTime;

/// 2025-01-01T00:00:00Z
const NOW: u64 = 1_735_689_600_000;
/// The Testnet delay of a withdrawal.
const DELAY: u64 = 300_000;
const NOOP: &[u8] = b"\x81\xa4type\xa4noop";
const APPLIED: ActionResult = ActionResult::Applied;
const VALIDATOR: Address = [9; 20];

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-staking-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Self(dir)
    }
    fn open(&self) -> NodeEngine {
        NodeEngine::open_or_restore(ChainName::Testnet, &self.0).unwrap()
    }
    /// With two spot tokens, the second of which is the native one.
    fn start(&self, period: u64) -> NodeEngine {
        let mut engine = self.open();
        for name in ["USDC", "HYPE"] {
            engine.register_spot_token(SpotTokenSpec { name: name.into(), sz_decimals: 2, wei_decimals: 8 });
        }
        engine.begin_block_guard_mut().bucket_millis = period;
        engine
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// There is no private key here. Any well-formed signature recovers to some
/// address, which is another one for each body.
fn signed(action: &[u8], nonce: u64) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction {
        signature,
        vault_address: None,
        action,
        is_frontend: false,
        nonce,
        expires_after: None,
    }
}

fn withdrawal(wei: u64, nonce: u64) -> (Vec<u8>, Address) {
    body(UserAction::CWithdraw { wei, nonce })
}

fn deposit(wei: u64, nonce: u64) -> (Vec<u8>, Address) {
    body(UserAction::CDeposit { wei, nonce })
}

fn delegation(wei: u64, is_undelegate: bool, nonce: u64) -> (Vec<u8>, Address) {
    body(UserAction::TokenDelegate { validator: VALIDATOR, wei, is_undelegate, nonce })
}

/// A signed body and its signer.
fn body(action: UserAction<'_>) -> (Vec<u8>, Address) {
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    let chain = ChainSelector::Testnet;
    let nonce = action.nonce();
    let body = UserSignedAction { signature_chain_id_le, chain, action }
        .encode(ContainerMode::Map, DataMode::Binary)
        .unwrap();
    let curve = &verification_primitives().curve;
    let user = signed(&body, nonce).recover_named_signer(chain, curve).unwrap();
    (body, user)
}

fn run(engine: &mut NodeEngine, time: u64, body: &[u8], nonce: u64) -> Result<ActionResult, EngineError> {
    let height = engine.latest_height() + 1;
    let tx_payload = encode_payload(time, &[signed(body, nonce)]).unwrap();
    engine.apply_block(NodeBlock {
        height,
        round: height,
        proposer_id: 0,
        tx_payload,
        evm_kvs_writes: vec![],
    })?;
    Ok(engine.last_action_results()[0].clone())
}

/// A block that only moves the clock.
fn tick(engine: &mut NodeEngine, time: u64) {
    let curve = &verification_primitives().curve;
    let user = signed(NOOP, time).recover_named_signer(ChainSelector::Testnet, curve).unwrap();
    // Only an account may sign it. An empty balance makes one.
    engine.credit_spot_user_balance(user, 0, 0).unwrap();
    assert_eq!(run(engine, time, NOOP, time).unwrap(), ActionResult::Noop);
}

fn spot(engine: &NodeEngine, user: &Address) -> Vec<(usize, u64)> {
    engine.spot_user_balances(user).into_iter().map(|(token, b)| (token, b.total)).collect()
}

#[test]
fn a_withdrawal_reaches_the_spot_balance_after_the_delay() {
    let dir = Dir::new("payout");
    let mut engine = dir.start(1_000);
    let (body, user) = withdrawal(60, NOW);
    engine.credit_staking_balance(user, 100);
    assert_eq!(run(&mut engine, NOW, &body, NOW).unwrap(), APPLIED);
    assert_eq!((engine.staking_user_balance(&user), engine.staking_pending_for_user(&user)), (100, 1));

    // A row that is due at the time of the block waits for a later one.
    tick(&mut engine, NOW + DELAY);
    assert!(spot(&engine, &user).is_empty());
    // The queue and the last bucket are in the checkpoint.
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let mut engine = dir.open();
    // This one is later, but in the same second as the last begin-block work.
    tick(&mut engine, NOW + DELAY + 999);
    assert!(spot(&engine, &user).is_empty());
    assert_eq!(engine.staking_user_balance(&user), 100);
    tick(&mut engine, NOW + DELAY + 1_000);
    assert_eq!(spot(&engine, &user), [(1, 60)]);
    assert_eq!((engine.staking_user_balance(&user), engine.staking_pending_for_user(&user)), (40, 0));
    tick(&mut engine, NOW + 2 * DELAY);
    assert_eq!(spot(&engine, &user), [(1, 60)]);

    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    let ask = format!(r#"{{"type":"spotClearinghouseState","user":"{}"}}"#, format_hex_20(&user));
    let reply = http_post(server.local_addr(), "/info", &ask).unwrap().body;
    server.stop();
    let row = r#"{"coin":"HYPE","token":1,"total":"0.0000006","hold":"0.0","entryNtl":"0.0"}"#;
    assert_eq!(reply, format!(r#"{{"balances":[{row}]}}"#));
}

#[test]
fn payouts_come_before_the_actions_of_the_block() {
    let dir = Dir::new("order");
    let mut engine = dir.start(1);
    // Five rows are the most. They are due when the sixth action runs.
    let later = NOW + DELAY + 1;
    let (body, user) = withdrawal(10, later);
    engine.credit_staking_balance(user, 60);
    let (first, other) = withdrawal(1, NOW);
    engine.credit_staking_balance(other, 1);
    assert_eq!(run(&mut engine, NOW, &first, NOW).unwrap(), APPLIED);
    let at = node115_staking::jailing::JailingTime::new(739_252, 0, 0);
    for _ in 0..5 {
        engine.queue_staking_withdrawal(at, user, 10).unwrap();
    }
    assert_eq!(run(&mut engine, later, &body, later).unwrap(), APPLIED);
    assert_eq!((spot(&engine, &user), spot(&engine, &other)), (vec![(1, 50)], vec![(1, 1)]));
    assert_eq!((engine.staking_user_balance(&user), engine.staking_pending_for_user(&user)), (10, 1));
}

#[test]
fn withdrawals_are_refused_with_the_tags_of_node_115() {
    const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
    let dir = Dir::new("tags");
    let mut engine = dir.start(1);
    let mut attempt = |wei: u64, balance: u64, queued: &[u64]| {
        let nonce = NOW + engine.latest_height();
        let (body, user) = withdrawal(wei, nonce);
        engine.credit_staking_balance(user, balance);
        for &row in queued {
            let at = node115_staking::jailing::JailingTime::new(739_252, 1, 0);
            engine.queue_staking_withdrawal(at, user, row).unwrap();
        }
        let before = engine.staking_pending_for_user(&user);
        let result = run(&mut engine, nonce, &body, nonce).unwrap();
        let added = engine.staking_pending_for_user(&user) - before;
        assert_eq!(added, u64::from(result == APPLIED));
        result
    };
    let rejected = ActionResult::Rejected;
    assert_eq!(attempt(LIMIT, u64::MAX, &[]), rejected(0x154));
    assert_eq!(attempt(LIMIT - 1, u64::MAX, &[]), APPLIED);
    assert_eq!(attempt(0, 10, &[]), rejected(0x31));
    assert_eq!(attempt(11, 10, &[]), rejected(0x142));
    assert_eq!(attempt(10, 10, &[]), APPLIED);
    assert_eq!(attempt(1, 0, &[]), rejected(0x142));
    assert_eq!(attempt(6, 10, &[5]), rejected(0x142));
    assert_eq!(attempt(5, 10, &[5]), APPLIED);
    // The balance is compared before the rows are counted.
    assert_eq!(attempt(1, 6, &[1; 5]), rejected(0x143));
    assert_eq!(attempt(2, 6, &[1; 5]), rejected(0x142));

    let dir = Dir::new("no-native");
    let mut engine = dir.open();
    engine.begin_block_guard_mut().bucket_millis = 1;
    for (wei, tag) in [(0, 0x10a), (LIMIT, 0x154)] {
        let nonce = NOW + wei % 2 + 2 * u64::from(wei == 0);
        let body = withdrawal(wei, nonce).0;
        assert_eq!(run(&mut engine, NOW, &body, nonce).unwrap(), rejected(tag));
    }
}

#[test]
fn a_state_without_the_begin_block_period_takes_no_withdrawal() {
    let dir = Dir::new("no-period");
    let mut engine = dir.start(0);
    let (body, user) = withdrawal(1, NOW);
    engine.credit_staking_balance(user, 1);
    let root = engine.abci_state_root();
    let error = run(&mut engine, NOW, &body, NOW).unwrap_err();
    assert_eq!(error.to_string(), "block refused: action 0: cWithdraw is not implemented");
    assert_eq!((engine.latest_height(), engine.abci_state_root()), (0, root));
    engine.begin_block_guard_mut().bucket_millis = 1;
    assert_ne!(engine.abci_state_root(), root);
    assert_eq!(run(&mut engine, NOW, &body, NOW).unwrap(), APPLIED);
}

#[test]
fn a_deposit_moves_the_native_token_into_staking() {
    const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
    let dir = Dir::new("deposit");
    // A deposit needs no begin-block work.
    let mut engine = dir.start(0);
    let rejected = ActionResult::Rejected;
    let mut nonce = NOW;
    let mut attempt = |wei: u64, total: u64, staked: u64| {
        nonce += 1;
        let (body, user) = deposit(wei, nonce);
        // The other token does not count.
        engine.credit_spot_user_balance(user, 0, u64::MAX).unwrap();
        if total != 0 {
            engine.credit_spot_user_balance(user, 1, total).unwrap();
        }
        engine.credit_staking_balance(user, staked);
        let result = run(&mut engine, nonce, &body, nonce).unwrap();
        let left = spot(&engine, &user).get(1).map_or(0, |row| row.1);
        let moved = engine.staking_user_balance(&user) - staked;
        assert_eq!((total - left, moved), if result == APPLIED { (wei, wei) } else { (0, 0) });
        result
    };
    assert_eq!(attempt(4, 10, 3), APPLIED);
    assert_eq!(attempt(10, 10, 0), APPLIED);
    assert_eq!(attempt(LIMIT - 1, u64::MAX, 0), APPLIED);
    assert_eq!(attempt(LIMIT, u64::MAX, 0), rejected(0x154));
    assert_eq!(attempt(0, 10, 0), rejected(0x30));
    assert_eq!(attempt(11, 10, 0), rejected(0x2d));
    assert_eq!(attempt(1, 0, 0), rejected(0x2d));
    assert_eq!(attempt(2, 10, u64::MAX - 1), rejected(0xc3));

    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);
    assert_eq!(dir.open().abci_state_root(), root);

    // Without the token, the amount is not looked at.
    let dir = Dir::new("deposit-no-native");
    let (body, _) = deposit(LIMIT, NOW);
    assert_eq!(run(&mut dir.open(), NOW, &body, NOW).unwrap(), rejected(0x10a));
}

#[test]
fn a_deposit_can_be_withdrawn_and_paid_out() {
    let dir = Dir::new("round");
    let mut engine = dir.start(1);
    let (out, user) = withdrawal(5, NOW);
    engine.credit_staking_balance(user, 5);
    run(&mut engine, NOW, &out, NOW).unwrap();
    // The payout of this block is what a deposit in it can use.
    let later = NOW + DELAY + 1;
    let (back, saver) = deposit(5, later);
    let at = node115_staking::jailing::JailingTime::new(739_252, 0, 0);
    engine.credit_staking_balance(saver, 5);
    engine.queue_staking_withdrawal(at, saver, 5).unwrap();
    assert_eq!(run(&mut engine, later, &back, later).unwrap(), APPLIED);
    assert_eq!((spot(&engine, &user), engine.staking_user_balance(&user)), (vec![(1, 5)], 0));
    assert_eq!((spot(&engine, &saver), engine.staking_user_balance(&saver)), (vec![(1, 0)], 5));
}

/// One validator, and the epoch that begins with the next block.
fn open_validator(engine: &mut NodeEngine) {
    let round = engine.latest_height() + 1;
    let mut epochs = engine.epochs_mut();
    (epochs.period, epochs.n_keep, epochs.history.anchor) = (2, 3, round);
    drop(epochs);
    let mut state = engine.delegations_mut();
    let registered_at = JailingTime::new(739_000, 0, 0);
    let info = ValidatorDelegationInfo { profile_disabled: false, delegations_disabled: false, registered_at };
    state.validators.insert(VALIDATOR, info);
    state.active_stakes.insert(VALIDATOR, ActiveValidatorStake { epoch_min_stake: 0, current_stake: 0 });
    drop(state);
    let block = NodeBlock { height: round, round, proposer_id: 0, tx_payload: vec![], evm_kvs_writes: vec![] };
    engine.apply_block(block).unwrap();
    assert_eq!(engine.epochs().epoch(), Some(round));
}

#[test]
fn delegated_stake_survives_a_restart() {
    const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
    let dir = Dir::new("delegate");
    let mut engine = dir.start(1);
    let (body, user) = delegation(60, false, NOW);
    engine.credit_staking_balance(user, 100);
    let root = engine.abci_state_root();
    let error = run(&mut engine, NOW, &body, NOW).unwrap_err();
    assert_eq!(error.to_string(), "block refused: action 0: tokenDelegate is not implemented");
    assert_eq!(engine.abci_state_root(), root);

    open_validator(&mut engine);
    let root = engine.abci_state_root();
    assert_eq!(run(&mut engine, NOW, &body, NOW).unwrap(), APPLIED);
    assert_eq!((engine.staking_user_balance(&user), engine.delegations().user_total_delegated(&user)), (40, 60));
    assert_ne!(engine.abci_state_root(), root);

    let (root, state) = (engine.abci_state_root(), engine.delegations().clone());
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let mut engine = dir.open();
    assert_eq!((engine.abci_state_root(), engine.delegations()), (root, &state));

    // Another account has nothing to take back.
    let (back, other) = delegation(60, true, NOW + 1);
    assert_ne!(user, other);
    let rejected = ActionResult::Rejected;
    assert_eq!(run(&mut engine, NOW + 1, &back, NOW + 1).unwrap(), rejected(0x10d));
    for (wei, tag) in [(LIMIT, 0x154), (LIMIT - 1, 0x10b), (0, 0x33)] {
        let nonce = NOW + 2 + wei % 7;
        let body = delegation(wei, false, nonce).0;
        assert_eq!(run(&mut engine, nonce, &body, nonce).unwrap(), rejected(tag));
    }

    let config =
        HttpServerConfig { bind_addr: ([127, 0, 0, 1], 0).into(), serve_info: true, serve_evm_rpc: false };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    let ask = format!(r#"{{"type":"delegatorSummary","user":"{}"}}"#, format_hex_20(&user));
    let reply = http_post(server.local_addr(), "/info", &ask).unwrap().body;
    server.stop();
    assert_eq!(
        reply,
        r#"{"delegated":"0.0000006","undelegated":"0.0000004","totalPendingWithdrawal":"0.0","nPendingWithdrawals":0}"#
    );

    // Without the token, the amount is only compared with the limit.
    let dir = Dir::new("delegate-no-native");
    let mut engine = dir.open();
    open_validator(&mut engine);
    for (wei, tag) in [(0, 0x10a), (LIMIT, 0x154)] {
        let nonce = NOW + u64::from(wei == 0);
        assert_eq!(run(&mut engine, NOW, &delegation(wei, false, nonce).0, nonce).unwrap(), rejected(tag));
    }
}

#[test]
fn a_withdrawal_counts_delegated_stake_before_the_rows() {
    let dir = Dir::new("delegated-withdrawal");
    let mut engine = dir.start(1);
    let mut attempt = |wei: u64, balance: u64, rows: usize, delegated: u64| {
        let nonce = NOW + engine.latest_height();
        let (body, user) = withdrawal(wei, nonce);
        engine.credit_staking_balance(user, balance);
        let at = JailingTime::new(739_252, 1, 0);
        for _ in 0..rows {
            engine.queue_staking_withdrawal(at, user, 1).unwrap();
        }
        let row = UserDelegation { amount: delegated, locked_until: at };
        engine.delegations_mut().user_delegations.insert(user, [(VALIDATOR, row)].into());
        run(&mut engine, nonce, &body, nonce).unwrap()
    };
    let rejected = ActionResult::Rejected;
    assert_eq!(attempt(2, 6, 5, 0), rejected(0x142));
    assert_eq!(attempt(2, 6, 5, 1), rejected(0x143));
    assert_eq!(attempt(3, 6, 5, 1), rejected(0x142));
    // It is compared, but cannot be withdrawn.
    assert_eq!(attempt(2, 1, 0, 5), rejected(0x142));
    assert_eq!(attempt(1, 1, 0, 5), APPLIED);
    assert_eq!(attempt(1, 1, 0, u64::MAX), rejected(0x142));
}
