//! Settings that a user changes with a signed action and that move no balance:
//! `evmUserModify`, which `eth_usingBigBlocks` reports, `setDisplayName`, and
//! the dusting switch of `spotUser`.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::nested::NestedAction;
use action_wire::user::{ContainerMode, L1Action, SignedAction};
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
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

#[test]
fn settings_are_per_user_and_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("hl-settings-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let mode = ContainerMode::Map;
    let big = L1Action::EvmUserModify { using_big_blocks: Some(true) }.encode(mode).unwrap();
    let small = L1Action::EvmUserModify { using_big_blocks: Some(false) }.encode(mode).unwrap();
    let name = L1Action::SetDisplayName { display_name: "somebody" }.encode(mode).unwrap();
    let dust = NestedAction::SpotUserToggleDusting { opt_out: true }.encode(mode).unwrap();
    let bodies = [&big, &small, &name, &dust];

    let users = bodies.map(|body| signer(body));
    let mut engine = open();
    for user in users {
        engine.credit_spot_user_balance(user, 0, 0).unwrap();
    }
    let before = engine.abci_state_root();
    engine
        .apply_block(NodeBlock {
            height: 1,
            round: 1,
            proposer_id: 0,
            tx_payload: encode_payload(NOW, &bodies.map(|body| signed(body))).unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(engine.last_action_results(), [const { ActionResult::Applied }; 4]);
    let root = engine.abci_state_root();
    assert_ne!(root, before);
    // The lane of the local block is not a setting of a user.
    assert!(!engine.using_big_blocks());
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let mut engine = open();
    assert_eq!(engine.abci_state_root(), root);
    assert_eq!(users.map(|user| engine.user_has_big_blocks(&user)), [true, false, false, false]);
    assert_eq!(users.map(|user| engine.display_name(&user).is_some()), [false, false, true, false]);
    assert_eq!(engine.display_name(&users[2]), Some("somebody"));
    assert_eq!(users.map(|user| engine.opted_out_of_spot_dusting(&user)), [false, false, false, true]);

    // Nor does the lane change what a user is told.
    engine.set_using_big_blocks(true);
    let server = LocalHttpServer::start(
        Arc::new(RwLock::new(engine)),
        HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            serve_info: false,
            serve_evm_rpc: true,
        },
    )
    .unwrap();
    let ask = |params: &str| {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_usingBigBlocks"{params}}}"#);
        http_post(server.local_addr(), "/evm", &body).unwrap().body
    };
    for (user, expected) in [(users[0], "true"), (users[1], "false"), ([9; 20], "false")] {
        let reply = ask(&format!(r#","params":["{}"]"#, format_hex_20(&user)));
        assert!(reply.contains(&format!(r#""result":{expected}"#)), "{reply}");
    }
    for none in ["", r#","params":[]"#] {
        let reply = ask(none);
        assert!(reply.contains("-32602") && reply.contains("No more params"), "{reply}");
    }
    for bad in [r#","params":["0x01"]"#, r#","params":[1]"#] {
        let reply = ask(bad);
        assert!(reply.contains("-32602") && !reply.contains("No more params"), "{reply}");
    }
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
