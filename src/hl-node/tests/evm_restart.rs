//! Code, storage and block history are served by `/evm`, so they have to be
//! there after a restart. State of an unfinished transaction must not be.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use evm::{
    EvmAccountRecord, ExecutorConfig, HyperEvmSpecId, L1Effect, Transaction, TxKind, U256, keccak256,
};
use global_constants::ChainName;
use hl_node::engine::{EngineError, NodeBlock, NodeEngine, format_hex_20, format_hex_32};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};

const CONTRACT: [u8; 20] = [0x42; 20];
const SLOT: [u8; 32] = [1; 32];

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-evm-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Self(dir)
    }
    fn open(&self) -> Result<NodeEngine, EngineError> {
        NodeEngine::open_or_restore(ChainName::Testnet, &self.0)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn serve(engine: NodeEngine) -> LocalHttpServer {
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        serve_info: false,
        serve_evm_rpc: true,
    };
    LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap()
}

/// Replies to `eth_getCode` and `eth_getStorageAt`.
fn served(engine: NodeEngine) -> [serde_json::Value; 2] {
    let server = serve(engine);
    let address = format_hex_20(&CONTRACT);
    let slot = format_hex_32(&SLOT);
    let replies = [
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getCode","params":["{address}","latest"]}}"#),
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getStorageAt","params":["{address}","{slot}","latest"]}}"#),
    ]
    .map(|request| {
        let reply = http_post(server.local_addr(), "/evm", &request).unwrap();
        serde_json::from_str::<serde_json::Value>(&reply.body).unwrap()["result"].clone()
    });
    server.stop();
    replies
}

#[test]
fn served_code_and_storage_survive_a_restart() {
    let dir = Dir::new("serve");
    let mut engine = dir.open().unwrap();
    let empty = engine.abci_state_root();
    engine.evm_state_mut().set_contract(CONTRACT, [9; 32], vec![0x60, 0x2a]);
    let coded = engine.abci_state_root();
    engine.evm_state_mut().sstore(CONTRACT, SLOT, [0x77; 32]);
    let root = engine.abci_state_root();
    assert!(empty != coded && coded != root);
    // Neither of these outlives its transaction, so the root ignores them.
    engine.evm_state_mut().tstore(CONTRACT, SLOT, [0x55; 32]);
    engine.evm_state_mut().sload(CONTRACT, [2; 32]);
    assert_eq!(engine.abci_state_root(), root);
    engine.persist_checkpoint().unwrap();
    let before = served(engine);

    let mut engine = dir.open().unwrap();
    assert_eq!(engine.abci_state_root(), root);
    assert_eq!(engine.evm_state().tload(&CONTRACT, &SLOT), [0; 32]);
    assert_eq!(engine.evm_state_mut().sload(CONTRACT, SLOT), ([0x77; 32], false));
    let after = served(engine);
    assert_eq!(after, before);
    assert_eq!(after, ["0x602a".to_string(), format!("0x{}", "77".repeat(32))]);
}

#[test]
fn altered_adapter_state_is_refused() {
    let dir = Dir::new("tamper");
    let mut engine = dir.open().unwrap();
    engine.evm_state_mut().set_contract(CONTRACT, [9; 32], vec![0x60, 0x2a]);
    engine.evm_state_mut().sstore(CONTRACT, SLOT, [0x77; 32]);
    let path = engine.persist_checkpoint().unwrap().join("ledgers.bin");
    drop(engine);
    let saved = fs::read(&path).unwrap();
    assert!(!saved.is_empty());
    for index in 0..saved.len() {
        let mut altered = saved.clone();
        altered[index] ^= 1;
        fs::write(&path, altered).unwrap();
        assert!(dir.open().is_err(), "byte {index}");
    }
    fs::write(&path, &saved).unwrap();
    assert!(dir.open().is_ok());
}

/// Moves the L1 to `height`.
fn advance(engine: &mut NodeEngine, height: u64) {
    let (round, tx_payload) = (height, height.to_be_bytes().to_vec());
    engine
        .apply_block(NodeBlock { height, round, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] })
        .unwrap();
}

/// Builds an EVM block with one call of `CONTRACT`, which logs.
fn build(engine: &mut NodeEngine, big: bool, nonce: u64) {
    let mut tx = Transaction::legacy(
        [0xa1; 20],
        TxKind::Call(CONTRACT),
        nonce,
        U256::ZERO,
        Vec::new(),
        100_000,
        U256::from_u64(200_000_000),
    );
    tx.hash = [nonce as u8 + 1; 32];
    let mut effects: Vec<L1Effect> = Vec::new();
    let (time, fee, spec) = (1_700_000_000 + nonce, 100_000_000 + nonce, HyperEvmSpecId::Prague);
    let config = ExecutorConfig { chain_id: 998, ..ExecutorConfig::default() };
    let output = if big {
        engine.build_big_evm_block_and_apply_l1_effects(
            time, fee, spec, config, &[tx], None, &|_, _| false, &mut effects,
        )
    } else {
        engine.build_small_evm_block_and_apply_l1_effects(
            time, fee, spec, config, &[tx], None, &|_, _| false, &mut effects,
        )
    };
    output.unwrap();
}

const HISTORY: [(&str, &str); 19] = [
    ("eth_blockNumber", "[]"),
    ("eth_gasPrice", "[]"),
    ("eth_bigBlockGasPrice", "[]"),
    ("eth_getBlockByNumber", r#"["latest",true]"#),
    ("eth_getBlockByNumber", r#"["0x1",true]"#),
    ("eth_getBlockByNumber", r#"["0x2",false]"#),
    ("eth_getBlockReceipts", r#"["0x2"]"#),
    ("eth_getBlockReceipts", r#"["latest"]"#),
    ("eth_getTransactionReceipt", r#"["0x0202020202020202020202020202020202020202020202020202020202020202"]"#),
    ("eth_getLogs", r#"[{"fromBlock":"0x1","toBlock":"latest"}]"#),
    ("eth_getLogs", r#"[{}]"#),
    ("eth_feeHistory", r#"["0x3","latest",[0,50,100]]"#),
    ("eth_feeHistory", r#"["0x1","0x2",[]]"#),
    // Missing data: block 0 is not stored and block 4 does not exist yet.
    ("eth_getBlockByNumber", r#"["earliest",false]"#),
    ("eth_getBlockByNumber", r#"["0x4",false]"#),
    ("eth_getBlockReceipts", r#"["0x4"]"#),
    ("eth_getLogs", r#"[{"fromBlock":"0x0","toBlock":"latest"}]"#),
    ("eth_getLogs", r#"[{"fromBlock":"0x1","toBlock":"0x4"}]"#),
    ("eth_feeHistory", r#"["0x4","latest",[]]"#),
];

fn history(engine: NodeEngine) -> Vec<serde_json::Value> {
    let server = serve(engine);
    let replies = HISTORY
        .iter()
        .map(|(method, params)| {
            let request = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
            let reply = http_post(server.local_addr(), "/evm", &request).unwrap();
            serde_json::from_str(&reply.body).unwrap()
        })
        .collect();
    server.stop();
    replies
}

/// #115 numbers a new EVM block from the latest one in the EVM state, small and big alike
/// (0x29a904c), and not from the L1 height (RE-012-i11361-evm-head).
#[test]
fn history_and_block_numbers_continue_after_a_restart() {
    let dir = Dir::new("history");
    let mut engine = dir.open().unwrap();
    let code = vec![0x60, 0x20, 0x60, 0x00, 0xa0, 0x00]; // LOG0 of 32 zero bytes
    engine.evm_state_mut().set_account(
        [0xa1; 20],
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
    );
    engine.evm_state_mut().set_contract(CONTRACT, keccak256(&code), code);
    for height in 1..=7 {
        advance(&mut engine, height);
    }
    assert_eq!(engine.evm_head(), 0);
    build(&mut engine, false, 0);
    build(&mut engine, true, 1); // a small and a big block at one L1 height
    advance(&mut engine, 8);
    advance(&mut engine, 9);
    build(&mut engine, false, 2);
    assert_eq!((engine.latest_height(), engine.evm_head()), (9, 3));
    engine.persist_checkpoint().unwrap();
    let before = history(engine);

    let after = history(dir.open().unwrap());
    for ((request, a), b) in HISTORY.iter().zip(&after).zip(&before) {
        assert_eq!(a, b, "{request:?}");
    }
    assert_eq!(after[0]["result"], "0x3");
    assert_eq!(after[3]["result"]["parentHash"], after[5]["result"]["hash"]);
    assert_eq!(after[5]["result"]["parentHash"], after[4]["result"]["hash"]);
    let logged: Vec<_> = after[9]["result"].as_array().unwrap().iter().map(|log| &log["blockNumber"]).collect();
    assert_eq!(logged, ["0x1", "0x2", "0x3"]);
    assert_eq!(after[10]["result"].as_array().unwrap().len(), 1);
    assert_eq!(after[11]["result"]["oldestBlock"], "0x1");
    assert_eq!(after[11]["result"]["baseFeePerGas"].as_array().unwrap().len(), 4);
    for (reply, number) in after[13..16].iter().zip([0, 4, 4]) {
        assert_eq!(reply["error"]["code"], -32603);
        assert_eq!(reply["error"]["message"], format!("invalid block height: {number}"));
    }
    for reply in &after[16..] {
        assert_eq!(reply["error"]["code"], -32602);
        assert_eq!(reply["error"]["message"], "invalid block range");
    }

    let mut engine = dir.open().unwrap();
    let latest = engine.evm_block_at(3).unwrap().hash;
    build(&mut engine, true, 3);
    assert_eq!((engine.latest_height(), engine.evm_head()), (9, 4));
    assert_eq!(engine.evm_block_at(4).unwrap().parent_hash, latest);
}
