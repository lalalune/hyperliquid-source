//! `approveAgent`: from the next block on, the key of the agent acts for the
//! account that approved it.

use std::fs;
use std::sync::{Arc, RwLock};

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{Cancel, OrderAction};
use action_wire::user::{ContainerMode, DataMode, SignedAction, UserAction, UserSignedAction};
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{EngineError, NodeBlock, NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_consensus::verification_primitives;
use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
use node115_orderbook::tif_name_codec::Tif;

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

fn run(engine: &mut NodeEngine, actions: &[&[u8]]) -> Result<Vec<ActionResult>, EngineError> {
    let height = engine.latest_height() + 1;
    let actions: Vec<_> = actions.iter().map(|body| signed(body)).collect();
    let tx_payload = encode_payload(NOW, &actions).unwrap();
    engine.apply_block(NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] })?;
    Ok(engine.last_action_results().to_vec())
}

#[test]
fn an_agent_cancels_the_order_of_its_owner_after_a_restart() {
    let dir = std::env::temp_dir().join(format!("hl-agents-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let cancel = OrderAction::Cancel { cancels: vec![Cancel { asset: 7, oid: 1 }], f: false }
        .encode(ContainerMode::Map)
        .unwrap();
    let agent = signer(&cancel);
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    let action = UserAction::ApproveAgent { agent_address: agent, agent_name: Some("bot"), nonce: NOW };
    let approve = UserSignedAction { signature_chain_id_le, chain: ChainSelector::Testnet, action }
        .encode(ContainerMode::Map, DataMode::Binary)
        .unwrap();
    let owner = signer(&approve);

    let mut engine = open();
    engine.credit_spot_user_balance(owner, 0, 0).unwrap();
    let request = InsertOrderRequest {
        builder: None,
        oid: 1,
        user: owner,
        side: Side::Bid,
        limit_px: Px(100),
        sz: Sz(5),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: 1,
        cloid: None,
    };
    let mut risk = UnboundedRiskOracle::default();
    engine.books_mut().insert_order(7, request, &mut risk, &mut NoopOverflowSink).unwrap();

    // Without the period of the begin-block work an agent would never expire.
    let error = run(&mut engine, &[&approve]).unwrap_err().to_string();
    assert_eq!(error, "block refused: action 0: approveAgent is not implemented");
    engine.begin_block_guard_mut().bucket_millis = 1_000;

    // All signers are looked up before the first action.
    let unknown = ActionResult::Rejected(0x5b);
    assert_eq!(run(&mut engine, &[&approve, &cancel]).unwrap(), [ActionResult::Applied, unknown]);
    assert_eq!(engine.agent_owner(&agent), Some(owner));
    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let mut engine = open();
    assert_eq!((engine.abci_state_root(), engine.agent_owner(&agent)), (root, Some(owner)));
    assert_eq!(run(&mut engine, &[&cancel]).unwrap(), [ActionResult::Cancelled(vec![Ok(1)])]);
    assert_eq!(engine.agent_owner(&owner), None);

    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let root = engine.abci_state_root();
    let engine = Arc::new(RwLock::new(engine));
    let server = LocalHttpServer::start(Arc::clone(&engine), config).unwrap();
    let ask = |user| {
        let body = format!(r#"{{"type":"extraAgents","user":"{}"}}"#, format_hex_20(user));
        http_post(server.local_addr(), "/info", &body).unwrap().body
    };
    let (address, until) = (format_hex_20(&agent), NOW + 90 * 86_400_000);
    assert_eq!(ask(&owner), format!(r#"[{{"name":"bot","address":"{address}","validUntil":{until}}}]"#));
    assert_eq!(ask(&agent), "[]");
    // A restored agent can resolve its owner even though it has no agents
    // of its own. The fresh userRole lookup reads the reverse tracker.
    let role = |user| {
        let body = format!(r#"{{"type":"userRole","user":"{}"}}"#, format_hex_20(user));
        http_post(server.local_addr(), "/info", &body).unwrap()
    };
    assert_ne!(owner, agent);
    let reply = role(&agent);
    assert_eq!(reply.status_code, 200, "{}", reply.body);
    let hex = owner.map(|b| format!("{b:02x}")).concat();
    assert_eq!(reply.body, format!(r#"{{"role":"agent","data":{{"user":"0x{hex}"}}}}"#));
    // The owner was charged for an action, so it has a row in the table of users.
    assert_eq!(role(&owner).body, r#"{"role":"user"}"#);
    // Without a market the engine counts as empty, and a miss does not determine a role.
    assert_eq!(role(&[0; 20]).status_code, 500);
    for bad in [r#"{"type":"userRole"}"#, r#"{"type":"userRole","user":"0x07"}"#] {
        assert_eq!(http_post(server.local_addr(), "/info", bad).unwrap().status_code, 422);
    }
    assert_eq!(engine.read().unwrap().abci_state_root(), root);
    server.stop();
    let _ = fs::remove_dir_all(&dir);
}
