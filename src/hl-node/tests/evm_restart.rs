//! Code and storage in the EVM adapter are served by `/evm`, so they have to be
//! there after a restart. State of an unfinished transaction must not be.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use global_constants::ChainName;
use hl_node::engine::{EngineError, NodeEngine, format_hex_20, format_hex_32};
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

/// Replies to `eth_getCode` and `eth_getStorageAt`.
fn served(engine: NodeEngine) -> [serde_json::Value; 2] {
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        serve_info: false,
        serve_evm_rpc: true,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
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
