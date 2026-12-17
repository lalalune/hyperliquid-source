//! A restart must not let a bridge deposit be credited twice or a withdrawal
//! be requested or finalized twice, and votes already given must still count.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use bridge::finalize_vote::FinalizationAction;
use bridge::{
    BridgeMachineError, BridgeTime, BridgeVoteOutcome, DepositElectorate,
    DepositOutcome, DepositVotePayload, DepositVoter, EthEventId, Node115BridgeEvent, ValidatorSetSnapshot, ValidatorStake,
};
use global_constants::ChainName;
use hl_node::engine::{EngineError, NodeEngine};

const V1: [u8; 20] = [0x11; 20];
const V2: [u8; 20] = [0x22; 20];
const USER: [u8; 20] = [0xab; 20];
const DEST: [u8; 20] = [0xcd; 20];
const MEMBER: [u8; 20] = [0x55; 20];
const FINISHED: DepositOutcome = DepositOutcome::Finished { credited: true };
const NOW: BridgeTime = BridgeTime::new(100, 10, 0);

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-bridge-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Self(dir)
    }
    fn open(&self) -> Result<NodeEngine, EngineError> {
        NodeEngine::open_or_restore(ChainName::Testnet, &self.0)
    }
    fn restart(&self, engine: NodeEngine) -> NodeEngine {
        engine.persist_checkpoint().unwrap();
        let root = engine.abci_state_root();
        drop(engine);
        let engine = self.open().unwrap();
        assert_eq!(engine.abci_state_root(), root);
        engine
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Neither validator has two thirds alone.
fn validators() -> ValidatorSetSnapshot {
    let stake = |hot_address: [u8; 20]| ValidatorStake { key: [hot_address[0]; 32], hot_address, cold_address: hot_address, power: 50 };
    ValidatorSetSnapshot { epoch: 1, validators: vec![stake(V1), stake(V2)] }
}

fn vote(
    engine: &mut NodeEngine,
    voter: DepositVoter,
    block_number: u64,
    usd: u64,
) -> Result<DepositOutcome, BridgeMachineError> {
    let event = EthEventId {
        block_number,
        t: 1,
        event_type: Node115BridgeEvent::Deposit,
        log_index: 0,
        tx_hash: [0x44; 32],
    };
    let (validators, members) = (validators(), BTreeSet::from([MEMBER]));
    engine.bridge2_state_mut().vote_eth_deposit(
        voter,
        &event,
        &DepositVotePayload { user: USER, usd },
        NOW,
        DepositElectorate { validators: &validators, members: &members },
    )
}

fn deposit(
    engine: &mut NodeEngine,
    by: [u8; 20],
    block_number: u64,
) -> Result<DepositOutcome, BridgeMachineError> {
    vote(engine, DepositVoter::Validator(by), block_number, 5_000_000)
}

fn finalize(
    engine: &mut NodeEngine,
    by: [u8; 20],
    nonce: u64,
) -> Result<BridgeVoteOutcome, BridgeMachineError> {
    let action = FinalizationAction { hash: [7; 32], nonce, amount: 400, user: USER, destination: DEST };
    engine.bridge2_state_mut().vote_withdrawal_finalized(by, &action, NOW, &validators())
}

fn reached(outcome: Result<BridgeVoteOutcome, BridgeMachineError>) -> bool {
    matches!(outcome, Ok(BridgeVoteOutcome::QuorumReached { votes: 2, .. }))
}

#[test]
fn finished_bridge_events_stay_finished() {
    let dir = Dir::new("finished");
    let mut engine = dir.open().unwrap();
    deposit(&mut engine, V1, 500).unwrap();
    assert_eq!(deposit(&mut engine, V2, 500), Ok(FINISHED));
    engine.bridge2_state_mut().request_withdrawal(USER, DEST, 400, 7).unwrap();
    finalize(&mut engine, V1, 7).unwrap();
    assert!(reached(finalize(&mut engine, V2, 7)));

    let mut engine = dir.restart(engine);
    assert_eq!(engine.bridge2_state().bal, 4_999_600);
    assert_eq!(deposit(&mut engine, V1, 500), Ok(DepositOutcome::Recorded));
    assert_eq!(engine.bridge2_state().bal, 4_999_600);
    assert!(matches!(
        vote(&mut engine, DepositVoter::Validator(V1), 500, 9_000_000),
        Err(BridgeMachineError::DepositFinishedOtherwise(_))
    ));
    assert!(finalize(&mut engine, V1, 7).is_err());

    // Pruning forgets the event, and the block limit then stands in for it.
    assert_eq!(engine.bridge2_state_mut().prune(NOW), (1, 1));
    let mut engine = dir.restart(engine);
    assert!(matches!(
        deposit(&mut engine, V1, 500),
        Err(BridgeMachineError::PrunedDepositBlock { last_pruned: 500, .. })
    ));
}

#[test]
fn open_votes_continue() {
    let dir = Dir::new("open");
    let mut engine = dir.open().unwrap();
    deposit(&mut engine, V1, 1).unwrap();
    let mut engine = dir.restart(engine);
    assert_eq!(deposit(&mut engine, V2, 1), Ok(FINISHED));
    let payload = engine.bridge2_state_mut().request_withdrawal(USER, DEST, 400, 7).unwrap();
    let sign = |engine: &mut NodeEngine, by| {
        let set = validators();
        engine.bridge2_state_mut().sign_withdrawal(by, USER, DEST, 400, 7, [1; 65], &set, |p, _| {
            assert_eq!(*p, payload);
            Some(by)
        })
    };
    sign(&mut engine, V1).unwrap();
    finalize(&mut engine, V1, 7).unwrap();
    let mut engine = dir.restart(engine);
    assert!(matches!(
        engine.bridge2_state_mut().request_withdrawal(USER, DEST, 400, 7),
        Err(BridgeMachineError::DuplicateWithdrawal(_))
    ));
    assert!(reached(sign(&mut engine, V2)));
    assert!(reached(finalize(&mut engine, V2, 7)));
}

/// With a member fraction, both groups decide, also across a restart.
#[test]
fn member_votes_continue() {
    let dir = Dir::new("members");
    let mut engine = dir.open().unwrap();
    engine.bridge2_state_mut().eth_id_to_deposit_votes.member_fraction = 0.5;
    assert_eq!(deposit(&mut engine, V1, 1), Ok(DepositOutcome::Recorded));
    assert_eq!(deposit(&mut engine, V2, 1), Ok(DepositOutcome::Recorded));
    let mut engine = dir.restart(engine);
    assert_eq!(vote(&mut engine, DepositVoter::Member(MEMBER), 1, 5_000_000), Ok(FINISHED));
    assert_eq!(dir.restart(engine).bridge2_state().eth_id_to_deposit_votes.member_fraction, 0.5);
}

#[test]
fn altered_bridge_state_is_refused() {
    let dir = Dir::new("tamper");
    let mut engine = dir.open().unwrap();
    let empty = engine.abci_state_root();
    deposit(&mut engine, V1, 500).unwrap();
    let voted = engine.abci_state_root();
    assert_ne!(voted, empty);
    deposit(&mut engine, V2, 500).unwrap();
    assert_ne!(engine.abci_state_root(), voted);
    engine.bridge2_state_mut().request_withdrawal(USER, DEST, 400, 7).unwrap();
    let path = engine.persist_checkpoint().unwrap().join("ledgers.bin");
    drop(engine);
    let saved = fs::read(&path).unwrap();
    for index in 0..saved.len() {
        let mut altered = saved.clone();
        altered[index] ^= 1;
        fs::write(&path, altered).unwrap();
        assert!(dir.open().is_err(), "byte {index}");
    }
    fs::write(&path, &saved).unwrap();
    assert!(dir.open().is_ok());
}
