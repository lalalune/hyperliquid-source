//! Signers of validators vote one of them into jail with signed blocks, and
//! votes run out at the start of a later block.

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::nested::{CSigner, NestedAction};
use action_wire::user::{ContainerMode, SignedAction};
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine};
use l1_shared::chain_ext::TESTNET_ADDRESSES;
use node115_consensus::verification_primitives;
use node115_staking::delegation::{ActiveValidatorStake, ValidatorDelegationInfo};
use node115_staking::jailing::JailingTime;
use node115_staking::validator_lifecycle::{RegisteredValidator, ValidatorProfileInput};

/// 2025-01-01T00:00:00Z, and the votes end a minute later.
const NOW: u64 = 1_735_689_600_000;
const UNTIL: &str = "2025-01-01T00:01:00";
const TARGET: Address = [7; 20];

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

fn vote(jail_until: &str) -> Vec<u8> {
    let vote = CSigner::VoteJail { signer: TARGET, jail_until };
    NestedAction::CSigner(vote).encode(ContainerMode::Map).unwrap()
}

fn run(engine: &mut NodeEngine, actions: &[(&[u8], u64)], time_ms: u64) -> Result<Vec<ActionResult>, String> {
    let height = engine.latest_height() + 1;
    let actions: Vec<_> = actions.iter().map(|(action, nonce)| signed(action, *nonce)).collect();
    let tx_payload = encode_payload(time_ms, &actions).unwrap();
    let block = NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
    engine.apply_block(block).map_err(|error| error.to_string())?;
    Ok(engine.last_action_results().to_vec())
}

fn validator(engine: &mut NodeEngine, owner: Address, signer: Address) {
    const STAKE: u64 = 10;
    let registered_at = JailingTime::new(739_000, 0, 0);
    let profile = ValidatorProfileInput {
        node_ip: [8, 8, 8, owner[0]],
        name: "name".into(),
        description: String::new(),
        commission_bps: 500,
        disable_delegations: false,
        signer,
    };
    let last_signer_or_ip_change = registered_at;
    let row = RegisteredValidator { profile, registered_at, last_signer_or_ip_change, total_delegated: STAKE };
    engine.validators_mut().validators.insert(owner, row);
    let info = ValidatorDelegationInfo { profile_disabled: false, delegations_disabled: false, registered_at };
    let mut stakes = engine.delegations_mut();
    stakes.validators.insert(owner, info);
    stakes.active_stakes.insert(owner, ActiveValidatorStake { epoch_min_stake: STAKE, current_stake: STAKE });
}

#[test]
fn votes_jail_a_signer_or_run_out() {
    let dir = std::env::temp_dir().join(format!("hl-signers-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let mut engine = open();
    let body = vote(UNTIL);
    // Three of the four validators of the chain decide.
    for (n, owner) in (0..3).zip(TESTNET_ADDRESSES) {
        validator(&mut engine, owner, signer(&body, NOW + n));
    }
    validator(&mut engine, [3; 20], TARGET);
    engine.validators_mut().permissionless = true;
    let error = run(&mut engine, &[(&body, NOW)], NOW).unwrap_err();
    assert_eq!(error, "block refused: action 0: CSignerAction is not implemented");

    let mut epochs = engine.epochs_mut();
    (epochs.period, epochs.n_keep, epochs.history.anchor) = (5, 2, 1);
    drop(epochs);
    engine.begin_block_guard_mut().bucket_millis = 1000;
    run(&mut engine, &[], NOW).unwrap();

    // Nobody here has an account. A stranger is told so by the jail.
    let (applied, stranger) = (ActionResult::Applied, ActionResult::Rejected(0x99));
    let votes = [0, 1, 3].map(|n| (&body[..], NOW + n));
    assert_eq!(run(&mut engine, &votes, NOW).unwrap(), [applied.clone(), applied.clone(), stranger]);
    assert!(engine.validators().jailed_signers.is_empty());
    assert_eq!(engine.validators().jail_votes[&TARGET].len(), 2);
    let error = run(&mut engine, &[(&vote("2025-01-01T00:01:00.0"), NOW + 4)], NOW).unwrap_err();
    assert_eq!(error, "block refused: action 0: malformed");

    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);
    for (later, jailed) in [(59_999, true), (60_000, false)] {
        let mut engine = open();
        assert_eq!(engine.abci_state_root(), root);
        assert_eq!(run(&mut engine, &[(&body, NOW + 2)], NOW + later).unwrap(), [applied.clone()]);
        // If the first votes have run out, the last one alone is not enough.
        assert_eq!(engine.validators().jailed_signers.contains(&TARGET), jailed);
        assert_eq!(engine.validators().jail_votes.contains_key(&TARGET), !jailed);
        let deadline = engine.validators().jailed_until.get(&TARGET).copied();
        assert_eq!(deadline, jailed.then(|| JailingTime::new(739_252, 60, 0)));
        // A deadline that has passed is dropped, and the signer stays in jail.
        run(&mut engine, &[], NOW + 61_000).unwrap();
        assert!(engine.validators().jailed_until.is_empty());
        assert_eq!(engine.validators().jailed_signers.contains(&TARGET), jailed);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
