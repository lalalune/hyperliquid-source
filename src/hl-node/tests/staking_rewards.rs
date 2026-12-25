//! Blocks stage, pay and delegate the rewards of stakers, against blocks that
//! `0x3c3f780` of node #115 ran on its own bytes, also after a restart.

use std::path::{Path, PathBuf};

use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use global_constants::ChainName;
use hl_node::block_actions::encode_payload;
use hl_node::engine::{NodeBlock, NodeEngine};
use node115_staking::StakingChain;
use node115_staking::jailing::JailingTime;
use node115_staking::withdrawal_queue::{PendingWithdrawalSummary, QueuedWithdrawal};

#[path = "../../node115-staking/tests/common/end_block_vectors.rs"]
#[allow(dead_code)]
mod end_block_vectors;
use end_block_vectors::{Block, Case, cases, expected, lost, show_state, total};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(name: &str) -> Dir {
    let dir = Dir(std::env::temp_dir().join(format!("hl-rewards-{name}-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    dir
}

fn copy_dir(source: &Path, destination: &Path) {
    std::fs::create_dir_all(destination).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn millis(time: JailingTime) -> u64 {
    let days = i64::from(time.major) - i64::from(JailingTime::EPOCH.major);
    (days as u64 * 86_400 + u64::from(time.seconds)) * 1000 + u64::from(time.nanos) / 1_000_000
}

fn chain(case: &Case) -> ChainName {
    if case.state.chain == StakingChain::Mainnet { ChainName::Mainnet } else { ChainName::Testnet }
}

/// An engine with the state before the first block of `case`.
fn engine(case: Case, dir: &Dir) -> (NodeEngine, Vec<Block>) {
    let mut engine = NodeEngine::open_or_restore(chain(&case), &dir.0).unwrap();
    for name in ["USDC", "HYPE"] {
        engine.register_spot_token(SpotTokenSpec { name: name.into(), sz_decimals: 2, wei_decimals: 8 });
    }
    let mut state = case.state;
    let mut queue = engine.staking_balances_mut();
    queue.user_balances = std::mem::take(&mut state.stakes.user_balances);
    queue.long_term_lockups = state.lockups;
    let time = JailingTime::new(800_000, 0, 0);
    for (user, wei) in std::mem::take(&mut state.stakes.pending_withdrawals) {
        queue.pending_by_user.insert(user, PendingWithdrawalSummary { pending_wei: wei, pending_count: 1 });
        queue.queue_by_maturity.entry(time).or_default().push(QueuedWithdrawal { user, wei });
    }
    drop(queue);
    *engine.delegations_mut() = state.stakes;
    *engine.validators_mut() = state.validators;
    *engine.staking_rewards_mut() = state.cycle;
    let mut epochs = engine.epochs_mut();
    let policy = state.histories.stake_policy;
    (epochs.period, epochs.n_keep, epochs.limit) = (policy.interval, policy.capacity, state.limit);
    epochs.history = state.histories.stakes;
    drop(epochs);
    (engine, case.blocks)
}

fn show(engine: &NodeEngine) -> String {
    let queue = engine.staking_balances();
    let (balances, lockups) = (&queue.user_balances, &queue.long_term_lockups);
    let history = &engine.epochs().history;
    show_state(engine.delegations(), balances, lockups, engine.validators(), history, engine.staking_rewards())
}

fn sum(engine: &NodeEngine) -> u128 {
    total(engine.delegations(), &engine.staking_balances().user_balances, engine.staking_rewards())
}

fn block(round: u64, height: u64, tx_payload: Vec<u8>) -> NodeBlock {
    NodeBlock { height, round, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] }
}

fn apply(engine: &mut NodeEngine, at: &Block) {
    if let Some(supply) = at.supply {
        engine.set_spot_token_max_supply(1, supply);
    }
    let payload = encode_payload(millis(at.now), &[]).unwrap();
    engine.apply_block(block(at.round, engine.latest_height() + 1, payload)).unwrap();
}

#[test]
fn blocks_leave_the_state_of_the_target() {
    let mut seen = 0;
    for case in cases() {
        let (name, before) = (case.name, case.before);
        let chain = chain(&case);
        let first = dir(name);
        let (mut engine, blocks) = engine(case, &first);
        assert_eq!(show(&engine), expected(before).0, "{name}");
        let wei = sum(&engine) - lost(name);
        let (start, end) = blocks.split_at(blocks.len() / 2);
        for at in start {
            apply(&mut engine, at);
            assert_eq!(show(&engine), expected(at.after).0, "{name} at {}", at.round);
        }

        let root = engine.abci_state_root();
        engine.persist_checkpoint().unwrap();
        let second = dir(&format!("{name}-again"));
        copy_dir(&first.0.join("checkpoint"), &second.0.join("checkpoint"));
        let mut again = NodeEngine::open_or_restore(chain, &second.0).unwrap();
        assert_eq!(again.abci_state_root(), root);
        for at in end {
            for engine in [&mut engine, &mut again] {
                apply(engine, at);
                assert_eq!(show(engine), expected(at.after).0, "{name} at {}", at.round);
                assert_eq!(sum(engine), wei, "{name} at {}", at.round);
            }
            assert_eq!(engine.abci_state_root(), again.abci_state_root());
        }
        seen += blocks.len();
    }
    assert_eq!(seen, 107);
}

#[test]
fn a_block_without_a_time_pays_nothing() {
    let case = cases().into_iter().find(|case| case.name == "staged_and_stage_together").unwrap();
    let dir = dir("untimed");
    let (mut engine, blocks) = engine(case, &dir);
    engine.set_spot_token_max_supply(1, blocks[0].supply.unwrap());
    let rewards = engine.staking_rewards().clone();
    engine.apply_block(block(blocks[0].round, 1, vec![])).unwrap();
    assert_eq!(*engine.staking_rewards(), rewards);
}

#[test]
fn a_refused_block_pays_nothing() {
    let case = cases().into_iter().find(|case| case.name == "staged_and_stage_together").unwrap();
    let dir = dir("refused");
    let (mut engine, blocks) = engine(case, &dir);
    apply(&mut engine, &blocks[0]);
    let (state, root) = (show(&engine), engine.abci_state_root());
    let payload = encode_payload(millis(blocks[1].now), &[]).unwrap();
    // The height of another block, and a payload that is cut off.
    assert!(engine.apply_block(block(blocks[1].round, 1, payload.clone())).is_err());
    assert!(engine.apply_block(block(blocks[1].round, 2, payload[..payload.len() - 1].to_vec())).is_err());
    assert_eq!((show(&engine), engine.abci_state_root()), (state, root));
    apply(&mut engine, &blocks[1]);
    assert_eq!(show(&engine), expected(blocks[1].after).0);
}
