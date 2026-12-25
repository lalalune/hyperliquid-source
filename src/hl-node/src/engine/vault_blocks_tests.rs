//! Vaults in blocks of signed actions, against the interpreted handlers of node
//! #115. The vectors and the comparison are those of `user_vaults`. Here each
//! operation is a block, and the node restarts from its checkpoint after it.
//!
//! There is no private key. The signatures are fixed, so each action has another
//! signer, and before each block the test makes this key an agent of the account
//! that acts.

use std::path::Path;

use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{Grouping, OrderAction};
use action_wire::user::{ContainerMode, L1Action, SignedAction};
use global_constants::ChainName;

use super::{NodeBlock, NodeEngine};
use crate::agents::Agents;
use crate::block_actions::{ActionResult, encode_payload};
use crate::user_vaults::trading_tests::{ISOLATED, LINKED, ONE_MARKET, THREE_MARKETS, VECTORS, World, number, replay_with};
use node115_consensus::verification_primitives;

fn body(world: &World, fields: &[&str]) -> Vec<u8> {
    let flag = |text: &str| [Some(false), Some(true), None][number::<usize>(text)];
    let action = match fields[0] {
        "order" | "exit" => {
            let action = OrderAction::Order { orders: vec![world.order(fields)], grouping: Grouping::Na, builder: None };
            return action.encode(ContainerMode::Map).unwrap();
        }
        "create" => L1Action::CreateVault {
            name: fields[5],
            description: fields[6],
            initial_usd: number(fields[2]),
            nonce: number(fields[4]),
            max_usdc_fee: Some(number(fields[3])),
        },
        "leverage" => L1Action::UpdateUserLeverage {
            asset: number(fields[2]),
            is_cross: fields[3] == "1",
            leverage: number(fields[4]),
        },
        "margin" => {
            L1Action::UpdateIsolatedMargin { asset: number(fields[2]), is_buy: true, ntli: number(fields[3]) }
        }
        "transfer" => L1Action::VaultTransfer {
            vault_address: world.who(fields[2]),
            is_deposit: fields[3] == "1",
            usd: number(fields[4]),
        },
        "distribute" => L1Action::VaultDistribute { vault_address: world.who(fields[2]), usd: number(fields[3]) },
        "modify" => L1Action::VaultModify {
            vault_address: world.who(fields[2]),
            allow_deposits: flag(fields[3]),
            always_close_on_withdraw: flag(fields[4]),
        },
        kind => panic!("{kind}"),
    };
    action.encode(ContainerMode::Map).unwrap()
}

/// The parts of the ledger that `World` has.
fn swap(engine: &mut NodeEngine, world: &mut World) {
    let ledgers = &mut engine.ledgers;
    std::mem::swap(&mut ledgers.perps, &mut world.perps);
    std::mem::swap(&mut ledgers.books, &mut world.books);
    std::mem::swap(&mut ledgers.vaults, &mut world.vaults);
    std::mem::swap(&mut ledgers.spot, &mut world.spot);
}

/// Run an operation in a block of its own, then restart.
fn run(dir: &Path, world: &mut World, fields: &[&str]) -> Option<String> {
    // Blocks accept no linked orders, so the links are made between blocks.
    if ["clock", "mark", "spot", "group", "peers", "children"].contains(&fields[0]) {
        return world.run(fields);
    }
    let body = body(world, fields);
    // The leader acts for a vault through `vaultAddress`.
    let (account, vault_address) = match (fields[1].starts_with('v'), world.who(fields[1])) {
        (true, vault) => ([0xb0; 20], Some(vault)),
        (false, user) => (user, None),
    };
    let open = || NodeEngine::open_or_restore(ChainName::Local, dir).unwrap();
    let mut engine = open();
    let height = engine.latest_height() + 1;
    let mut signature = [1; 65];
    signature[64] = 27;
    let nonce = world.now + height;
    let record = SignedAction { signature, vault_address, action: &body, is_frontend: false, nonce, expires_after: None };
    let key = record.recover_named_signer(ChainSelector::Local, &verification_primitives().curve).unwrap();

    swap(&mut engine, world);
    engine.ledgers.agents = Agents::new();
    let approved = engine.ledgers.agents.approve(ChainName::Local, world.now, account, 0, (key, false), None);
    assert_eq!(approved, Ok(Ok(())));
    let tx_payload = encode_payload(world.now, &[record]).unwrap();
    engine.apply_block(NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] }).unwrap();
    let reply = match engine.last_action_results() {
        [ActionResult::Applied] => "1a2".into(),
        [ActionResult::Rejected(tag)] => format!("{tag:x}"),
        [ActionResult::VaultCreated(key)] => {
            world.made.push(*key);
            key.iter().map(|byte| format!("{byte:02x}")).collect()
        }
        [ActionResult::Placed(rows)] => if rows[0].is_ok() { "ok" } else { "refused" }.into(),
        other => panic!("{other:?}"),
    };
    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let mut engine = open();
    assert_eq!(engine.abci_state_root(), root);
    swap(&mut engine, world);
    Some(reply)
}

#[test]
fn vaults_match_node_115_in_signed_blocks_with_a_restart_after_each() {
    let dir = std::env::temp_dir().join(format!("hl-vault-blocks-{}", std::process::id()));
    let (mut operations, mut differs) = (0, Vec::new());
    for (vectors, markets, names) in [
        (VECTORS, ONE_MARKET, &["deposit", "spot", "orders", "both"][..]),
        (ISOLATED, THREE_MARKETS, &["lifecycle", "isolated_flag_long", "three_orders"]),
        (LINKED, THREE_MARKETS, &["parent", "bracket", "exits_kept", "random_20"]),
    ] {
        for name in names {
            let named = |text: &str| text.starts_with(&format!("{name}\t"));
            let (counts, found) = replay_with(vectors, markets, named, |world, fields| run(&dir.join(name), world, fields));
            assert_eq!(counts[0], 1, "{name}");
            operations += counts[1];
            differs.extend(found);
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(differs.is_empty(), "{}", differs.join("\n\n"));
    assert_eq!(operations, 304);
}
