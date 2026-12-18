//! Blocks keep the stakes of earlier rounds, which give `tokenDelegate` its
//! epoch, also after a restart.

use std::path::PathBuf;

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::{ContainerMode, DataMode, SignedAction, UserAction, UserSignedAction};
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine};
use node115_consensus::verification_primitives;
use node115_staking::delegation::{ActiveValidatorStake, ValidatorDelegationInfo};
use node115_staking::jailing::JailingTime;

const NOW: u64 = 1_735_689_600_000;
const VALIDATOR: Address = [9; 20];

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Dir {
    fn open(&self) -> NodeEngine {
        NodeEngine::open_or_restore(ChainName::Testnet, &self.0).unwrap()
    }
}


fn copy_dir(source: &std::path::Path, destination: &std::path::Path) {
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

/// No private key: the signature is fixed, and recovers to some address.
fn signed(action: &[u8], nonce: u64) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction { signature, vault_address: None, action, is_frontend: false, nonce, expires_after: None }
}

/// A block at `round` in which somebody new delegates `wei`.
fn delegate(engine: &mut NodeEngine, round: u64, wei: u64) -> Result<(Address, ActionResult), String> {
    let nonce = NOW + round;
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    let action = UserAction::TokenDelegate { validator: VALIDATOR, wei, is_undelegate: false, nonce };
    let body = UserSignedAction { signature_chain_id_le, chain: ChainSelector::Testnet, action }
        .encode(ContainerMode::Map, DataMode::Binary)
        .unwrap();
    let curve = &verification_primitives().curve;
    let user = signed(&body, nonce).recover_named_signer(ChainSelector::Testnet, curve).unwrap();
    engine.credit_spot_user_balance(user, 0, 0).unwrap();
    engine.credit_staking_balance(user, wei);
    block(engine, round, encode_payload(nonce, &[signed(&body, nonce)]).unwrap())?;
    Ok((user, engine.last_action_results()[0].clone()))
}

fn block(engine: &mut NodeEngine, round: u64, tx_payload: Vec<u8>) -> Result<[u8; 32], String> {
    let height = engine.latest_height() + 1;
    let block = NodeBlock { height, round, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
    engine.apply_block(block).map_err(|error| error.to_string())
}

#[test]
fn epochs_go_on_after_a_restart() {
    let dir = Dir(std::env::temp_dir().join(format!("hl-epochs-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    let mut engine = dir.open();
    for name in ["USDC", "HYPE"] {
        engine.register_spot_token(SpotTokenSpec { name: name.into(), sz_decimals: 2, wei_decimals: 8 });
    }
    let mut state = engine.delegations_mut();
    let registered_at = JailingTime::new(739_000, 0, 0);
    let info = ValidatorDelegationInfo { profile_disabled: false, delegations_disabled: false, registered_at };
    state.validators.insert(VALIDATOR, info);
    state.active_stakes.insert(VALIDATOR, ActiveValidatorStake { epoch_min_stake: 0, current_stake: 0 });
    drop(state);
    let mut epochs = engine.epochs_mut();
    (epochs.period, epochs.n_keep, epochs.history.anchor) = (1000, 3, 10);
    drop(epochs);

    // Actions come before the row of their own block.
    assert_eq!(delegate(&mut engine, 10, 1).unwrap().1, ActionResult::Rejected(0x9b));
    assert_eq!(engine.epochs().epoch(), Some(10));
    let (user, result) = delegate(&mut engine, 1010, 2).unwrap();
    assert_eq!(result, ActionResult::Applied);
    assert_eq!(engine.delegations().validator_delegators[&VALIDATOR][&user].last_epoch, 10);

    // A block that is refused by an action does not move the clock.
    let stake = |engine: &mut NodeEngine, wei| {
        engine.delegations_mut().active_stakes.get_mut(&VALIDATOR).unwrap().current_stake = wei;
    };
    stake(&mut engine, u64::MAX);
    let error = delegate(&mut engine, 1500, 1).unwrap_err();
    assert_eq!(error, "block refused: action 0: the stake of a validator overflows");
    assert_eq!((engine.epochs().current_round, engine.latest_height()), (1010, 2));
    stake(&mut engine, 2);

    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    let restarted_dir = Dir(std::env::temp_dir().join(format!("hl-epochs-restarted-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&restarted_dir.0);
    // Keep the reference engine running. The second engine needs only the
    // committed checkpoint, never a copy of an open RocksDB directory.
    copy_dir(&dir.0.join("checkpoint"), &restarted_dir.0.join("checkpoint"));
    let mut again = restarted_dir.open();
    for engine in [&mut engine, &mut again] {
        assert_eq!(engine.abci_state_root(), root);
        block(engine, 2010, vec![]).unwrap();
        let (user, result) = delegate(engine, 2211, 3).unwrap();
        assert_eq!(result, ActionResult::Applied);
        // 2211 - 200 is past the row of 2010.
        assert_eq!(engine.delegations().validator_delegators[&VALIDATOR][&user].last_epoch, 2010);
        // The fourth row takes the place of the first.
        block(engine, 3010, vec![]).unwrap();
        assert_eq!(engine.epochs().history.resolve(10).map(|(round, _)| *round), None);
    }
    assert_ne!(engine.abci_state_root(), root);
    assert_eq!(engine.abci_state_root(), again.abci_state_root());
    let (round, row) = again.epochs().history.resolve(3210).unwrap();
    assert_eq!((*round, row.active[&VALIDATOR].current_stake), (3010, 5));
}
