//! A signed `CValidatorAction` registers a validator. Others can then delegate
//! to it, also after a restart.

use std::net::Ipv4Addr;

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::nested::{CValidator, NestedAction, ValidatorRegistration};
use action_wire::user::{ContainerMode, DataMode, SignedAction, UserAction, UserSignedAction};
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine};
use node115_consensus::verification_primitives;

const NOW: u64 = 1_735_689_600_000;

/// No private key: the signature is fixed, and recovers to some address.
fn signed(action: &[u8], nonce: u64) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction { signature, vault_address: None, action, is_frontend: false, nonce, expires_after: None }
}

/// The signer gets an account.
fn account(engine: &mut NodeEngine, action: &[u8], nonce: u64) -> Address {
    let curve = &verification_primitives().curve;
    let user = signed(action, nonce).recover_named_signer(ChainSelector::Testnet, curve).unwrap();
    engine.credit_spot_user_balance(user, 0, 0).unwrap();
    user
}

fn run(engine: &mut NodeEngine, action: &[u8], nonce: u64) -> Result<ActionResult, String> {
    let height = engine.latest_height() + 1;
    let tx_payload = encode_payload(nonce, &[signed(action, nonce)]).unwrap();
    let block = NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
    engine.apply_block(block).map_err(|error| error.to_string())?;
    Ok(engine.last_action_results()[0].clone())
}

fn encode(action: CValidator<'_>) -> Vec<u8> {
    NestedAction::CValidator(action).encode(ContainerMode::Map).unwrap()
}

#[test]
fn a_registered_validator_takes_stake_after_a_restart() {
    let dir = std::env::temp_dir().join(format!("hl-validators-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let mut engine = open();
    for name in ["USDC", "HYPE"] {
        engine.register_spot_token(SpotTokenSpec { name: name.into(), sz_decimals: 2, wei_decimals: 8 });
    }
    let register = encode(CValidator::Register {
        profile: ValidatorRegistration {
            node_ip: Ipv4Addr::new(8, 8, 8, 8),
            name: "name",
            description: "text",
            delegations_disabled: false,
            commission_bps: 500,
            signer: [7; 20],
        },
        unjailed: true,
        initial_wei: 60,
    });
    let validator = account(&mut engine, &register, NOW);
    engine.credit_staking_balance(validator, 100);
    let root = engine.abci_state_root();
    let error = run(&mut engine, &register, NOW).unwrap_err();
    assert_eq!(error, "block refused: action 0: CValidatorAction is not implemented");
    assert_eq!(engine.abci_state_root(), root);

    let mut epochs = engine.epochs_mut();
    (epochs.period, epochs.n_keep, epochs.history.anchor) = (2, 8, 1);
    drop(epochs);
    // The epoch begins with a block.
    let block = NodeBlock { height: 1, round: 1, proposer_id: 0, tx_payload: vec![], evm_kvs_writes: vec![] };
    engine.apply_block(block).unwrap();
    engine.validators_mut().allowlist.insert(validator);
    assert_eq!(run(&mut engine, &register, NOW).unwrap(), ActionResult::Applied);
    assert_eq!(engine.staking_user_balance(&validator), 40);

    let root = engine.abci_state_root();
    let state = (engine.validators().clone(), engine.delegations().clone());
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let mut engine = open();
    assert_eq!(engine.abci_state_root(), root);
    assert_eq!((engine.validators(), engine.delegations()), (&state.0, &state.1));
    let row = &engine.validators().validators[&validator];
    assert_eq!((row.profile.node_ip, row.profile.commission_bps, row.profile.signer), ([8; 4], 500, [7; 20]));

    let nonce = NOW + 1;
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    let action = UserAction::TokenDelegate { validator, wei: 5, is_undelegate: false, nonce };
    let delegate = UserSignedAction { signature_chain_id_le, chain: ChainSelector::Testnet, action }
        .encode(ContainerMode::Map, DataMode::Binary)
        .unwrap();
    let user = account(&mut engine, &delegate, nonce);
    engine.credit_staking_balance(user, 5);
    assert_eq!(run(&mut engine, &delegate, nonce).unwrap(), ActionResult::Applied);
    assert_eq!(engine.delegations().active_stakes[&validator].current_stake, 65);

    // The signer of the change is made a validator first.
    let nonce = NOW + 2;
    let change = encode(CValidator::ChangeProfile {
        node_ip: None,
        name: Some("other"),
        description: None,
        unjailed: true,
        disable_delegations: Some(true),
        commission_bps: Some(400),
        signer: None,
    });
    let changed = account(&mut engine, &change, nonce);
    let mut row = engine.validators().validators[&validator].clone();
    (row.profile.node_ip, row.profile.signer) = ([8, 8, 4, 4], [6; 20]);
    let info = engine.delegations().validators[&validator];
    engine.delegations_mut().validators.insert(changed, info);
    engine.validators_mut().validators.insert(changed, row);
    engine.validators_mut().allowlist.insert(changed);
    assert_eq!(run(&mut engine, &change, nonce).unwrap(), ActionResult::Applied);
    let profile = &engine.validators().validators[&changed].profile;
    assert_eq!((profile.name.as_str(), profile.description.as_str(), profile.commission_bps), ("other", "text", 400));
    assert!(engine.delegations().validators[&changed].profile_disabled);

    let nonce = NOW + 3;
    let unregister = encode(CValidator::Unregister);
    account(&mut engine, &unregister, nonce);
    assert_eq!(run(&mut engine, &unregister, nonce).unwrap(), ActionResult::Rejected(0x92));
    let _ = std::fs::remove_dir_all(&dir);
}
