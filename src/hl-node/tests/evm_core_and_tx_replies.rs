//! `/evm` loopback HTTP replies for all 14 remaining JSON-RPC methods in
//! `RE-012-i11361-request-inventory`:
//!   `eth_chainId`, `net_version`, `web3_clientVersion`, `eth_syncing`,
//!   `eth_maxPriorityFeePerGas`, `eth_gasPrice`, `eth_bigBlockGasPrice`,
//!   `eth_usingBigBlocks`, `eth_getBlockTransactionCountByHash`,
//!   `eth_getBlockTransactionCountByNumber`, `eth_getTransactionByBlockHashAndIndex`,
//!   `eth_getTransactionByBlockNumberAndIndex`, `eth_getTransactionByHash`, and
//!   `eth_sendRawTransaction`.
//! Evidence: `research/work-items/RE-012-i11361-evm-core-and-tx-replies`.

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use action_wire::eip712::ChainSelector;
use action_wire::user::{ContainerMode, L1Action, SignedAction};
use evm::{
    EvmAccountRecord, ExecutorConfig, HyperEvmSpecId, L1Effect, Transaction, TxKind, U256,
};
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20, format_hex_32};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use node115_consensus::verification_primitives;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-i11361-evm-core-and-tx-replies/vectors.tsv");
const NOW: u64 = 1_735_689_600_000;

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-evm-core-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn load_vectors() -> BTreeMap<(&'static str, &'static str), String> {
    let mut expected = BTreeMap::new();
    for row in VECTORS.lines().skip(1) {
        let c: Vec<_> = row.split('\t').collect();
        expected.insert((c[0], c[1]), c[2].to_owned());
    }
    assert_eq!(expected.len(), 23);
    expected
}

fn rpc_result(addr: SocketAddr, method: &str, params: &str) -> serde_json::Value {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let reply = http_post(addr, "/evm", &body).unwrap();
    assert_eq!(reply.status_code, 200, "{method}: {}", reply.body);
    serde_json::from_str(&reply.body).unwrap()
}

fn start_server(engine: NodeEngine) -> (Arc<RwLock<NodeEngine>>, LocalHttpServer) {
    let engine = Arc::new(RwLock::new(engine));
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        serve_info: false,
        serve_evm_rpc: true,
    };
    let server = LocalHttpServer::start(Arc::clone(&engine), config).unwrap();
    (engine, server)
}

#[test]
fn chain_constants_and_baseline_methods_match_node_115_vectors() {
    let expected = load_vectors();
    let user = format_hex_20(&[0xaa; 20]);
    let missing_hash = format_hex_32(&[0xee; 32]);

    for (chain, label) in [
        (ChainName::Local, "local"),
        (ChainName::Sandbox, "sandbox"),
        (ChainName::Testnet, "testnet"),
        (ChainName::Mainnet, "mainnet"),
    ] {
        let dir = Dir::new(label);
        let engine = NodeEngine::open_or_restore(chain, &dir.0).unwrap();
        let (eng, server) = start_server(engine);
        let addr = server.local_addr();
        let root = eng.read().unwrap().abci_state_root();

        for method in ["eth_chainId", "net_version", "web3_clientVersion"] {
            let v = rpc_result(addr, method, "[]");
            assert_eq!(
                v["result"].to_string(),
                expected[&(method, label)],
                "{method} on {label}"
            );
        }
        assert_eq!(
            rpc_result(addr, "eth_syncing", "[]")["result"].to_string(),
            expected[&("eth_syncing", "constant")]
        );
        assert_eq!(
            rpc_result(addr, "eth_maxPriorityFeePerGas", "[]")["result"].to_string(),
            expected[&("eth_maxPriorityFeePerGas", "constant")]
        );
        assert_eq!(
            rpc_result(addr, "eth_gasPrice", "[]")["result"].to_string(),
            expected[&("eth_gasPrice", "absent_parent_floor")]
        );
        assert_eq!(
            rpc_result(addr, "eth_bigBlockGasPrice", "[]")["result"].to_string(),
            expected[&("eth_bigBlockGasPrice", "absent_parent_floor")]
        );
        assert_eq!(
            rpc_result(addr, "eth_usingBigBlocks", &format!(r#"["{user}"]"#))["result"].to_string(),
            expected[&("eth_usingBigBlocks", "absent_user")]
        );
        assert_eq!(
            rpc_result(addr, "eth_getBlockTransactionCountByNumber", r#"["pending"]"#)["result"].to_string(),
            expected[&("eth_getBlockTransactionCountByNumber", "pending")]
        );
        assert_eq!(
            rpc_result(addr, "eth_getTransactionByBlockNumberAndIndex", r#"["pending","0x0"]"#)["result"].to_string(),
            expected[&("eth_getTransactionByBlockNumberAndIndex", "pending")]
        );
        assert_eq!(
            rpc_result(addr, "eth_getBlockTransactionCountByHash", &format!(r#"["{missing_hash}"]"#))["result"].to_string(),
            "null"
        );
        assert_eq!(
            rpc_result(addr, "eth_getTransactionByBlockHashAndIndex", &format!(r#"["{missing_hash}","0x0"]"#))["result"].to_string(),
            "null"
        );
        assert_eq!(
            rpc_result(addr, "eth_getTransactionByHash", &format!(r#"["{missing_hash}"]"#))["result"].to_string(),
            "null"
        );

        // Missing height returns #115 -32603 invalid block height.
        let miss_cnt = rpc_result(addr, "eth_getBlockTransactionCountByNumber", r#"["0x9"]"#);
        assert_eq!(miss_cnt["error"]["code"], -32603);
        let miss_tx = rpc_result(addr, "eth_getTransactionByBlockNumberAndIndex", r#"["0x9","0x0"]"#);
        assert_eq!(miss_tx["error"]["code"], -32603);

        // eth_sendRawTransaction refuses forwarding offline (-32000) and rejects non-hex (-32602).
        let send_err = rpc_result(addr, "eth_sendRawTransaction", r#"["0xdeadbeef"]"#);
        assert_eq!(send_err["error"]["code"], -32000);
        let bad_send = rpc_result(addr, "eth_sendRawTransaction", r#"["not-hex"]"#);
        assert_eq!(bad_send["error"]["code"], -32602);

        assert_eq!(eng.read().unwrap().abci_state_root(), root);
        server.stop();
    }
}

#[test]
fn populated_blocks_gas_quotes_tx_lookups_and_using_big_blocks_match_node_115() {
    let expected = load_vectors();
    let dir = Dir::new("populated");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();

    // 1. Enable big blocks for a recovered signer via signed evmUserModify.
    let big_body = L1Action::EvmUserModify { using_big_blocks: Some(true) }
        .encode(ContainerMode::Map)
        .unwrap();
    let mut sig = [1u8; 65];
    sig[64] = 27;
    let signed = SignedAction {
        signature: sig,
        vault_address: None,
        action: &big_body,
        is_frontend: false,
        nonce: NOW,
        expires_after: None,
    };
    let big_user = signed
        .recover_named_signer(ChainSelector::Testnet, &verification_primitives().curve)
        .unwrap();
    engine.credit_spot_user_balance(big_user, 0, 0).unwrap();
    engine
        .apply_block(NodeBlock {
            height: 1,
            round: 1,
            proposer_id: 0,
            tx_payload: encode_payload(NOW, &[signed]).unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(engine.last_action_results(), [ActionResult::Applied]);

    // 2. Fund sender and build one small block (2 txs) and one big block (0 txs, base_fee=200_000_000).
    let sender = [0xa1u8; 20];
    let recipient = [0xb2u8; 20];
    engine.evm_state_mut().set_account(
        sender,
        EvmAccountRecord {
            balance: 1_000_000_000_000_000_000,
            nonce: 0,
            code_hash: evm::keccak256(&[]),
        },
    );
    let mut tx0 = Transaction::legacy(
        sender,
        TxKind::Call(recipient),
        0,
        U256::from_u64(1),
        Vec::new(),
        21_000,
        U256::from_u64(200_000_000),
    );
    tx0.hash = [0x11; 32];
    let mut tx1 = Transaction::legacy(
        sender,
        TxKind::Call(recipient),
        1,
        U256::from_u64(2),
        Vec::new(),
        21_000,
        U256::from_u64(200_000_000),
    );
    tx1.hash = [0x22; 32];
    let config = ExecutorConfig { chain_id: 998, ..ExecutorConfig::default() };
    let mut effects: Vec<L1Effect> = Vec::new();
    engine
        .build_small_evm_block_and_apply_l1_effects(
            1_700_000_001,
            100_000_000,
            HyperEvmSpecId::Prague,
            config.clone(),
            &[tx0, tx1],
            None,
            &|_, _| false,
            &mut effects,
        )
        .unwrap();
    engine
        .build_big_evm_block_and_apply_l1_effects(
            1_700_000_002,
            200_000_000,
            HyperEvmSpecId::Prague,
            config,
            &[],
            None,
            &|_, _| false,
            &mut effects,
        )
        .unwrap();

    let b1_hash = format_hex_32(&engine.evm_block_at(1).unwrap().hash);
    let b2_hash = format_hex_32(&engine.evm_block_at(2).unwrap().hash);
    let tx0_hash = format_hex_32(&[0x11; 32]);
    let tx1_hash = format_hex_32(&[0x22; 32]);
    let big_user_hex = format_hex_20(&big_user);

    let (eng, server) = start_server(engine);
    let addr = server.local_addr();
    let root = eng.read().unwrap().abci_state_root();

    // eth_usingBigBlocks positive control.
    assert_eq!(
        rpc_result(addr, "eth_usingBigBlocks", &format!(r#"["{big_user_hex}"]"#))["result"].to_string(),
        expected[&("eth_usingBigBlocks", "enabled_user")]
    );

    // eth_gasPrice (low usage clamped to floor) & eth_bigBlockGasPrice (empty 30M block at 200M -> 175M = 0xa6e49c0).
    assert_eq!(
        rpc_result(addr, "eth_gasPrice", "[]")["result"].to_string(),
        expected[&("eth_gasPrice", "low_parent_clamped_to_floor")]
    );
    assert_eq!(
        rpc_result(addr, "eth_bigBlockGasPrice", "[]")["result"].to_string(),
        expected[&("eth_bigBlockGasPrice", "empty_big_parent")]
    );

    // Block transaction counts by number & hash.
    assert_eq!(rpc_result(addr, "eth_getBlockTransactionCountByNumber", r#"["0x1"]"#)["result"], "0x2");
    assert_eq!(rpc_result(addr, "eth_getBlockTransactionCountByNumber", r#"["latest"]"#)["result"], "0x0");
    assert_eq!(
        rpc_result(addr, "eth_getBlockTransactionCountByHash", &format!(r#"["{b1_hash}"]"#))["result"],
        "0x2"
    );
    assert_eq!(
        rpc_result(addr, "eth_getBlockTransactionCountByHash", &format!(r#"["{b2_hash}"]"#))["result"],
        "0x0"
    );

    // Transaction lookups by hash, block number + index, and block hash + index.
    let by_hash = rpc_result(addr, "eth_getTransactionByHash", &format!(r#"["{tx1_hash}"]"#));
    assert_eq!(by_hash["result"]["hash"], tx1_hash);
    assert_eq!(by_hash["result"]["blockNumber"], "0x1");
    assert_eq!(by_hash["result"]["transactionIndex"], "0x1");

    let by_num_idx = rpc_result(addr, "eth_getTransactionByBlockNumberAndIndex", r#"["0x1","0x0"]"#);
    assert_eq!(by_num_idx["result"]["hash"], tx0_hash);
    assert_eq!(
        rpc_result(addr, "eth_getTransactionByBlockNumberAndIndex", r#"["0x1","0x2"]"#)["result"],
        serde_json::Value::Null
    );

    let by_hash_idx = rpc_result(
        addr,
        "eth_getTransactionByBlockHashAndIndex",
        &format!(r#"["{b1_hash}","0x1"]"#),
    );
    assert_eq!(by_hash_idx["result"], by_hash["result"]);
    assert_eq!(
        rpc_result(
            addr,
            "eth_getTransactionByBlockHashAndIndex",
            &format!(r#"["{b1_hash}","0x2"]"#)
        )["result"],
        serde_json::Value::Null
    );

    assert_eq!(eng.read().unwrap().abci_state_root(), root);
    server.stop();
}
