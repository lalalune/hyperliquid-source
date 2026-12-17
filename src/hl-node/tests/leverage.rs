//! `updateLeverage` and `updateIsolatedMargin` as signed actions in a block, and
//! across a restart.

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::{ContainerMode, L1Action, SignedAction};
use clearinghouse::margin_user_state::MarginTier;
use exchange::perp_trade_limits::TradeTier;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{EngineError, NodeBlock, NodeEngine};
use hl_node::leverage::Choice;
use hl_node::perp_ledger::PerpMarket;
use node115_consensus::verification_primitives;

const NOW: u64 = 1_735_689_600_000;

/// No private key: the signature is fixed, and recovers to some address.
fn signed(action: &[u8]) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction { signature, vault_address: None, action, is_frontend: false, nonce: NOW, expires_after: None }
}

fn signer(action: &[u8]) -> Address {
    let curve = &verification_primitives().curve;
    signed(action).recover_named_signer(ChainSelector::Testnet, curve).unwrap()
}

fn request(asset: u32, is_cross: bool, leverage: u32) -> Vec<u8> {
    L1Action::UpdateUserLeverage { asset, is_cross, leverage }.encode(ContainerMode::Map).unwrap()
}

fn apply(engine: &mut NodeEngine, bodies: &[Vec<u8>]) -> Result<Vec<ActionResult>, EngineError> {
    let actions: Vec<_> = bodies.iter().map(|body| signed(body)).collect();
    let height = engine.latest_height() + 1;
    engine.apply_block(NodeBlock {
        height,
        round: height,
        proposer_id: 0,
        tx_payload: encode_payload(NOW, &actions).unwrap(),
        evm_kvs_writes: vec![],
    })?;
    Ok(engine.last_action_results().to_vec())
}

#[test]
fn the_choice_of_an_account_survives_a_restart() {
    let dir = std::env::temp_dir().join(format!("hl-leverage-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let bodies = [request(0, true, 3), request(0, false, 10), request(0, true, 11), request(1, true, 3)];
    let users = bodies.each_ref().map(|body| signer(body));

    let mut engine = open();
    for user in users {
        engine.credit_spot_user_balance(user, 0, 0).unwrap();
    }
    let root = engine.abci_state_root();
    let refused = apply(&mut engine, &bodies).unwrap_err().to_string();
    assert_eq!(refused, "block refused: action 0: updateLeverage is not implemented");

    let mut perps = engine.perps_mut();
    let (name, margin_table) = ("ABC".into(), 50);
    perps.markets.push(PerpMarket { name, sz_decimals: 2, margin_table, oracle_px: 10_000, mark_px: 10_000 });
    let margin = MarginTier { lower_bound: 0, max_leverage: 10, maintenance_deduction: 0 };
    perps.margin_tables.insert(margin_table, vec![TradeTier { margin, cap: None }]);
    drop(perps);

    // #115 cannot read a leverage of 0, so this is not a rejected action.
    let zero = [bodies[0].clone(), request(0, true, 0)];
    let listed = engine.abci_state_root();
    assert_ne!(listed, root);
    let refused = apply(&mut engine, &zero).unwrap_err().to_string();
    assert_eq!(refused, "block refused: action 1: malformed");
    assert_eq!(engine.abci_state_root(), listed);

    use ActionResult::{Applied, Rejected};
    let results = apply(&mut engine, &bodies).unwrap();
    assert_eq!(results, [Applied, Applied, Rejected(0x46), Rejected(0x64)]);
    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let engine = open();
    assert_eq!(engine.abci_state_root(), root);
    let choice = |is_cross, leverage| Some(Choice { is_cross, leverage, margin_table });
    let stored = users.map(|user| engine.perps().leverage(&user, 0));
    assert_eq!(stored, [choice(true, 3), choice(false, 10), None, None]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_refused_move_of_margin_leaves_a_leverage_that_survives_a_restart() {
    let dir = std::env::temp_dir().join(format!("hl-isolated-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let body = |asset, is_buy, ntli| {
        L1Action::UpdateIsolatedMargin { asset, is_buy, ntli }.encode(ContainerMode::Map).unwrap()
    };
    let bodies = [body(0, true, 5), body(0, false, 6), body(0, true, 0), body(1, true, 5)];
    let users = bodies.each_ref().map(|body| signer(body));

    let mut engine = open();
    for user in users {
        engine.credit_spot_user_balance(user, 0, 0).unwrap();
    }
    let refused = apply(&mut engine, &bodies).unwrap_err().to_string();
    assert_eq!(refused, "block refused: action 0: updateIsolatedMargin is not implemented");

    let mut perps = engine.perps_mut();
    let (name, margin_table) = ("ABC".into(), 50);
    perps.markets.push(PerpMarket { name, sz_decimals: 2, margin_table, oracle_px: 10_000, mark_px: 10_000 });
    // The first leverage is at most 20.
    let margin = MarginTier { lower_bound: 0, max_leverage: 40, maintenance_deduction: 0 };
    perps.margin_tables.insert(margin_table, vec![TradeTier { margin, cap: None }]);
    perps.balances = [(users[0], 5), (users[1], 5), (users[2], 5)].into();
    drop(perps);

    use ActionResult::Rejected;
    let results = apply(&mut engine, &bodies).unwrap();
    assert_eq!(results, [Rejected(0x4d), Rejected(0x4e), Rejected(0x4c), Rejected(0x64)]);
    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let engine = open();
    assert_eq!(engine.abci_state_root(), root);
    let stored = users.map(|user| engine.perps().leverage(&user, 0));
    assert_eq!(stored, [Some(Choice { is_cross: true, leverage: 20, margin_table }), None, None, None]);
    let _ = std::fs::remove_dir_all(&dir);
}
