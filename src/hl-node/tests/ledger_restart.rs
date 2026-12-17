//! Balances, withdrawals, approvals and nonces have to survive a restart, and
//! the state root has to notice when they do not.

use std::fs;
use std::path::PathBuf;

use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use global_constants::ChainName;
use hl_node::engine::{EngineError, NodeEngine};
use node115_staking::jailing::JailingTime;
use node115_staking::withdrawal_queue::WithdrawalQueueError;

const USER: [u8; 20] = [7; 20];

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-ledger-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Self(dir)
    }
    fn open(&self) -> Result<NodeEngine, EngineError> {
        NodeEngine::open_or_restore(ChainName::Testnet, &self.0)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn time(seconds: u32) -> JailingTime {
    JailingTime::new(0, seconds, 0)
}

/// A withdrawal stays queued at its due time and is released after it (`0x3cec4e0`).
fn after(due: JailingTime) -> JailingTime {
    JailingTime { nanos: due.nanos + 1, ..due }
}

#[test]
fn account_state_continues_after_a_restart() {
    let dir = Dir::new("continue");
    let mut engine = dir.open().unwrap();
    engine.credit_staking_balance(USER, 1_000);
    let due = engine.queue_staking_withdrawal(time(0), USER, 600).unwrap();
    assert_eq!(engine.record_user_nonce(USER, 41), None);
    let usdc = SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 };
    let token = engine.register_spot_token(usdc);
    engine.credit_spot_user_balance(USER, token, 500).unwrap();
    engine.approve_builder_fee(USER, [9; 20], 0.0005).unwrap();
    engine.persist_checkpoint().unwrap();
    let root = engine.abci_state_root();
    drop(engine);

    let mut engine = dir.open().unwrap();
    assert_eq!(engine.abci_state_root(), root);
    // 400 of 1000 is still free, so 500 more cannot be queued.
    assert_eq!(
        engine.queue_staking_withdrawal(time(1), USER, 500),
        Err(WithdrawalQueueError::InsufficientBalance)
    );
    assert!(engine.drain_mature_staking_withdrawals(due).is_empty());
    let drained = engine.drain_mature_staking_withdrawals(after(due));
    assert_eq!((drained.len(), drained[0].user, drained[0].wei), (1, USER, 600));
    assert_eq!(engine.user_nonce(&USER), Some(41));
    assert_eq!(engine.credit_spot_user_balance(USER, token, 1).unwrap().total, 501);
}

#[test]
fn every_ledger_change_moves_the_root() {
    let dir = Dir::new("root");
    let mut engine = dir.open().unwrap();
    let mut roots = vec![engine.abci_state_root()];
    engine.credit_staking_balance(USER, 10);
    roots.push(engine.abci_state_root());
    let due = engine.queue_staking_withdrawal(time(0), USER, 5).unwrap();
    roots.push(engine.abci_state_root());
    engine.record_user_nonce(USER, 1);
    roots.push(engine.abci_state_root());
    engine.record_user_nonce(USER, 2);
    roots.push(engine.abci_state_root());
    engine.approve_builder_fee(USER, [9; 20], 0.0001).unwrap();
    roots.push(engine.abci_state_root());
    engine.drain_mature_staking_withdrawals(after(due));
    roots.push(engine.abci_state_root());
    let count = roots.len();
    roots.sort_unstable();
    roots.dedup();
    assert_eq!(roots.len(), count);
}

#[test]
fn altered_missing_or_foreign_ledgers_are_refused() {
    let dir = Dir::new("tamper");
    let mut engine = dir.open().unwrap();
    engine.record_user_nonce(USER, 41);
    let path = engine.persist_checkpoint().unwrap().join("ledgers.bin");
    engine.record_user_nonce(USER, 42);
    drop(engine);
    let saved = fs::read(&path).unwrap();
    assert_eq!(dir.open().unwrap().user_nonce(&USER), Some(41));

    // Each byte matters: a change either fails to decode or moves the root.
    for index in 0..saved.len() {
        let mut altered = saved.clone();
        altered[index] ^= 1;
        fs::write(&path, altered).unwrap();
        assert!(dir.open().is_err(), "byte {index}");
    }
    fs::remove_file(&path).unwrap();
    assert!(matches!(dir.open(), Err(EngineError::StateRootMismatch { .. })));
    fs::write(&path, &saved).unwrap();
    assert!(dir.open().is_ok());
}

#[test]
fn checkpoints_without_ledgers_keep_their_root() {
    let dir = Dir::new("older");
    let engine = dir.open().unwrap();
    // The container log in RE-012-node115-gossip-file-reload has this root for
    // an empty Testnet state, from a build that stored no ledgers.
    let root = "0xf336ef6d55f286370a8705a6ff1a455a5ce5062582916f0b76e836e9382971ee";
    assert_eq!(engine.abci_state_root_hex(), root);
    let path = engine.persist_checkpoint().unwrap().join("ledgers.bin");
    drop(engine);
    assert_eq!(fs::read(&path).unwrap(), b"");
    fs::remove_file(&path).unwrap();
    assert_eq!(dir.open().unwrap().abci_state_root_hex(), root);
}
