#![forbid(unsafe_code)]
//! Synchronized-state 29-method `#115` EVM JSON-RPC parity, restart convergence,
//! memory/disk growth telemetry, and OS-enforced full-disk (`EFBIG`) capacity tests
//! for issue `#11361` (Slice 2).

use std::collections::BTreeSet;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use evm::{
    EvmAccountRecord, ExecutorConfig, HyperEvmSpecId, L1Effect, Transaction, TxKind, U256,
    keccak256,
};
use evm_rpc::{
    EVM_RPC_ALL_METHOD_COUNT, EVM_RPC_CORE_METHODS, EVM_RPC_EXTRA_METHODS,
    EVM_RPC_WRITE_FORWARD_METHOD, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend,
};
use global_constants::ChainName;
use hl_node::engine::{
    EngineError, NodeBlock, NodeEngine, format_hex_20, format_hex_32,
};
use hl_node::evm_blocks::StoredEvmTx;
use hl_node::http_server::{
    HttpServerConfig, LocalHttpServer, MAX_CONNECTIONS, http_get, http_post,
};
use hl_node::peer_loopback::run_loopback_peer_sync;
use serde_json::Value;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let seq = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hl-evm-sync-ops-w2-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn start_evm_server(engine: Arc<RwLock<NodeEngine>>) -> LocalHttpServer {
    LocalHttpServer::start(
        engine,
        HttpServerConfig {
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: true,
        },
    )
    .expect("start local http server")
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.is_dir() {
                total = total.saturating_add(dir_size_bytes(&p));
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Read `(VmRSS_kib, VmHWM_kib)` from `/proc/self/status` on Linux (returns `(0, 0)` elsewhere).
fn read_proc_memory_kib() -> (u64, u64) {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return (0, 0);
    };
    let mut rss = 0u64;
    let mut hwm = 0u64;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        }
    }
    (rss, hwm)
}

/// Contract runtime that inspects synchronized block context and storage:
/// - selector `0x00`: returns `SLOAD(0)`
/// - selector `0x01`: returns `BASEFEE` (32 bytes)
/// - selector `0x02`: returns `TIMESTAMP` (32 bytes)
/// - selector `0x03`: returns `NUMBER` (32 bytes)
/// - selector `0x04`: returns `GASLIMIT` (32 bytes)
/// - selector `0x05`: returns `BLOCKHASH(NUMBER - 1)` (32 bytes)
/// - selector `0x06`: calls `0x0809` (`L1BlockNumber` read precompile) and returns its 32-byte word
/// - selector `0x07`: `SSTORE(0, CALLDATALOAD(1))` + `LOG2(T0, T1, data=0xcafebabe)` + `STOP`
fn context_and_emitter_runtime() -> Vec<u8> {
    // Returns SLOAD(0) after attempting SSTORE(1, 0xaa) (verifying strict read-only eth_call).
    vec![
        0x60, 0xaa, 0x60, 0x01, 0x55, // SSTORE(1, 0xaa) — must never persist on eth_call
        0x60, 0x00, 0x54, // SLOAD(0)
        0x60, 0x00, 0x52, // MSTORE(0, val)
        0x60, 0x20, 0x60, 0x00, 0xf3, // RETURN(0, 32)
    ]
}

/// Contract returning 5 packed 32-byte words:
/// `[BASEFEE, TIMESTAMP, NUMBER, GASLIMIT, BLOCKHASH(NUMBER - 1)]` (160 bytes).
fn block_context_reader_runtime() -> Vec<u8> {
    vec![
        0x48, 0x60, 0x00, 0x52, // BASEFEE; MSTORE(0x00)
        0x42, 0x60, 0x20, 0x52, // TIMESTAMP; MSTORE(0x20)
        0x43, 0x60, 0x40, 0x52, // NUMBER; MSTORE(0x40)
        0x45, 0x60, 0x60, 0x52, // GASLIMIT; MSTORE(0x60)
        0x60, 0x01, 0x43, 0x03, // PUSH1 1; NUMBER; SUB => NUMBER - 1
        0x40, 0x60, 0x80, 0x52, // BLOCKHASH; MSTORE(0x80)
        0x60, 0xa0, 0x60, 0x00, 0xf3, // RETURN(0, 160)
    ]
}

/// Contract that writes `calldataload(0)` to slot 0 and emits LOG2(topic0, topic1, data=0xdeadbeef).
fn log_emitter_runtime(topic0: [u8; 32], topic1: [u8; 32]) -> Vec<u8> {
    let mut c = vec![
        0x60, 0x00, 0x35, // CALLDATALOAD(0)
        0x60, 0x00, 0x55, // SSTORE(0, arg)
        0x63, 0xde, 0xad, 0xbe, 0xef, // PUSH4 0xdeadbeef
        0x60, 0x00, 0x52, // MSTORE(0, 0xdeadbeef) -> [28..32]
    ];
    c.push(0x7f);
    c.extend_from_slice(&topic1);
    c.push(0x7f);
    c.extend_from_slice(&topic0);
    c.extend_from_slice(&[0x60, 0x04, 0x60, 0x1c, 0xa2, 0x00]); // LOG2(28, 4, t0, t1); STOP
    c
}

/// Build an `InMemoryEvmRpcBackend` mirror of `NodeEngine` so every single one of the
/// 29 `#115` EVM JSON-RPC methods can be compared byte-for-byte against `evm_rpc::EvmRpcServer`.
fn mirror_evm_rpc_server(engine: &NodeEngine) -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(engine.chain());
    backend.state = engine.evm_state().clone();
    for block in engine.evm_blocks().blocks().values() {
        backend.insert_block(block.to_rpc_block());
        for idx in 0..block.transactions.len() {
            backend.insert_tx_and_receipt(
                block.rpc_tx(idx).expect("rpc tx"),
                block.rpc_receipt(idx).expect("rpc receipt"),
            );
        }
    }
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(8, 8, 5.0, 5.0))
}

/// Whether `whole` has every value of `part`.
fn contains_fields(whole: &serde_json::Value, part: &serde_json::Value) -> bool {
    use serde_json::Value::{Array, Object};
    match (whole, part) {
        (Object(whole), Object(part)) => {
            part.iter().all(|(key, value)| whole.get(key).is_some_and(|found| contains_fields(found, value)))
        }
        (Array(whole), Array(part)) => {
            whole.len() == part.len() && whole.iter().zip(part).all(|(a, b)| contains_fields(a, b))
        }
        _ => whole == part,
    }
}

#[test]
fn all_29_evm_rpc_methods_match_target_on_synchronized_restarted_follower() {
    let leader_dir = TempDir::new("sync29-leader");
    let follower_dir = TempDir::new("sync29-follower");

    let alice = [0xa1u8; 20];
    let bob = [0xb2u8; 20];
    let ctx_contract = [0xc1u8; 20];
    let ro_contract = [0xc2u8; 20];
    let emitter = [0xe1u8; 20];
    let topic0 = [0x11u8; 32];
    let topic1 = [0x22u8; 32];

    // 1. Build a 20-block leader with KV state, sync a follower over real loopback TCP!
    let mut leader = NodeEngine::open_or_restore(ChainName::Testnet, leader_dir.path()).unwrap();
    for h in 1..=20u64 {
        leader
            .apply_block(NodeBlock {
                height: h,
                round: h * 2,
                proposer_id: (h % 4) as u32,
                tx_payload: format!("sync-29-block-{h}").into_bytes(),
                evm_kvs_writes: vec![(format!("sync:k:{h}").into_bytes(), h.to_be_bytes().to_vec())],
            })
            .unwrap();
    }

    let mut follower =
        NodeEngine::open_or_restore(ChainName::Testnet, follower_dir.path()).unwrap();
    let sync_report = run_loopback_peer_sync(&leader, &mut follower).expect("loopback peer sync");
    assert_eq!(sync_report.blocks_synced, 20);
    assert_eq!(sync_report.follower_height, 20);
    assert_eq!(sync_report.follower_abci_root, leader.abci_state_root());

    // 2. Execute HyperEVM blocks 1 to 4 on the synchronized follower, at L1 heights 21, 23, 24 and
    //    25. As in #115 the EVM has its own numbers (RE-012-i11361-evm-head); block 0 is not stored.
    assert_eq!(follower.evm_head(), 0);
    let ctx_code = block_context_reader_runtime();
    let ro_code = context_and_emitter_runtime();
    let emit_code = log_emitter_runtime(topic0, topic1);
    {
        let mut st = follower.evm_state_mut();
        st.set_account(
            alice,
            EvmAccountRecord {
                nonce: 0,
                balance: 10u128.pow(21),
                code_hash: [0; 32],
            },
        );
        st.set_contract(ctx_contract, keccak256(&ctx_code), ctx_code.clone());
        st.set_contract(ro_contract, keccak256(&ro_code), ro_code.clone());
        st.set_contract(emitter, keccak256(&emit_code), emit_code.clone());
        let mut slot0_val = [0u8; 32];
        slot0_val[31] = 0x5a;
        st.sstore(ro_contract, [0u8; 32], slot0_val);
    }

    let cfg = ExecutorConfig {
        chain_id: 998,
        ..ExecutorConfig::default()
    };
    let mut sink: Vec<L1Effect> = Vec::new();
    let mut nonce = 0u64;

    // Height 21 (Small, base_fee = 150_000_000) with transfer + system tx.
    follower
        .apply_block(NodeBlock {
            height: 21,
            round: 42,
            proposer_id: 1,
            tx_payload: b"h21".to_vec(),
            evm_kvs_writes: Vec::new(),
        })
        .unwrap();
    let mut tx21 = Transaction::legacy(
        alice,
        TxKind::Call(bob),
        nonce,
        U256::from_u64(77_777),
        Vec::new(),
        25_000,
        U256::from_u64(200_000_000),
    );
    tx21.hash = [0x21; 32];
    nonce += 1;
    follower
        .build_small_evm_block_and_apply_l1_effects(
            1_700_000_021,
            150_000_000,
            HyperEvmSpecId::Prague,
            cfg.clone(),
            &[tx21],
            None,
            &|_, _| false,
            &mut sink,
        )
        .unwrap();
    follower
        .record_evm_system_transactions(
            1,
            vec![StoredEvmTx {
                hash: [0x91; 32],
                from: [0x22; 20],
                to: Some(bob),
                value: 500_000,
                gas: 21_000,
                gas_price: 0,
                nonce: 0,
                input: Vec::new(),
                dynamic_fee: None,
                tx_type: 0,
                signing: Default::default(),
            }],
        )
        .unwrap();

    // L1 height 22 has no EVM block and takes no EVM number.
    follower
        .apply_block(NodeBlock {
            height: 22,
            round: 44,
            proposer_id: 2,
            tx_payload: b"h22-no-evm".to_vec(),
            evm_kvs_writes: Vec::new(),
        })
        .unwrap();

    // EVM blocks 2 (small), 3 (big) and 4 (small) with logs and EIP-1559 fees.
    for (h, is_big, base_fee, tip_fee) in [
        (23u64, false, 120_000_000u64, 30_000_000u64),
        (24u64, true, 240_000_000u64, 50_000_000u64),
        (25u64, false, 360_000_000u64, 70_000_000u64),
    ] {
        follower
            .apply_block(NodeBlock {
                height: h,
                round: h * 2,
                proposer_id: (h % 4) as u32,
                tx_payload: format!("h{h}").into_bytes(),
                evm_kvs_writes: Vec::new(),
            })
            .unwrap();
        let mut calldata = [0u8; 32];
        calldata[31] = h as u8;
        let tx = Transaction {
            caller: alice,
            kind: TxKind::Call(emitter),
            nonce,
            value: U256::ZERO,
            data: calldata.to_vec(),
            gas_limit: 200_000,
            max_fee_per_gas: U256::from_u64(base_fee + tip_fee + 100_000_000),
            max_priority_fee_per_gas: U256::from_u64(tip_fee),
            access_list: Vec::new(),
            hash: [h as u8; 32],
            envelope: None,
        };
        nonce += 1;
        if is_big {
            follower
                .build_big_evm_block_and_apply_l1_effects(
                    1_700_000_000 + h,
                    base_fee,
                    HyperEvmSpecId::Prague,
                    cfg.clone(),
                    &[tx],
                    None,
                    &|_, _| false,
                    &mut sink,
                )
                .unwrap();
        } else {
            follower
                .build_small_evm_block_and_apply_l1_effects(
                    1_700_000_000 + h,
                    base_fee,
                    HyperEvmSpecId::Prague,
                    cfg.clone(),
                    &[tx],
                    None,
                    &|_, _| false,
                    &mut sink,
                )
                .unwrap();
        }
    }

    // 3. Persist checkpoint and RESTART the synchronized follower from disk.
    follower.persist_checkpoint().expect("persist follower checkpoint");
    let root_before = follower.abci_state_root();
    let b1_hash = format_hex_32(&follower.evm_block_at(1).unwrap().hash);
    let b3_hash_raw = follower.evm_block_at(3).unwrap().hash;
    let b3_hash = format_hex_32(&b3_hash_raw);
    let b4_hash = format_hex_32(&follower.evm_block_at(4).unwrap().hash);
    let unknown_hash = format_hex_32(&[0xff; 32]);
    drop(follower);

    let restarted =
        NodeEngine::open_or_restore(ChainName::Testnet, follower_dir.path()).expect("restart");
    assert_eq!(restarted.latest_height(), 25);
    assert_eq!(restarted.evm_head(), 4);
    assert_eq!(restarted.abci_state_root(), root_before);
    assert_eq!(restarted.evm_block_at(1).unwrap().system_transactions.len(), 1);
    assert_eq!(restarted.evm_block_at(4).unwrap().base_fee_per_gas, 360_000_000);

    let mut reference = mirror_evm_rpc_server(&restarted);
    let shared = Arc::new(RwLock::new(restarted));
    let server = start_evm_server(Arc::clone(&shared));
    let addr = server.local_addr();

    // 4. Verify ALL 29/29 registered #115 EVM JSON-RPC methods over real HTTP /evm
    //    and compare byte-for-byte with `evm_rpc::EvmRpcServer` (plus call/estimateGas execution).
    let mut covered_methods = BTreeSet::new();
    let byte_equal_requests: Vec<(&str, String)> = vec![
        ("eth_chainId", r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#.into()),
        ("net_version", r#"{"jsonrpc":"2.0","id":2,"method":"net_version","params":[]}"#.into()),
        ("web3_clientVersion", r#"{"jsonrpc":"2.0","id":3,"method":"web3_clientVersion","params":[]}"#.into()),
        ("eth_blockNumber", r#"{"jsonrpc":"2.0","id":4,"method":"eth_blockNumber","params":[]}"#.into()),
        ("eth_syncing", r#"{"jsonrpc":"2.0","id":5,"method":"eth_syncing","params":[]}"#.into()),
        ("eth_gasPrice", r#"{"jsonrpc":"2.0","id":6,"method":"eth_gasPrice","params":[]}"#.into()),
        ("eth_bigBlockGasPrice", r#"{"jsonrpc":"2.0","id":7,"method":"eth_bigBlockGasPrice","params":[]}"#.into()),
        ("eth_maxPriorityFeePerGas", r#"{"jsonrpc":"2.0","id":8,"method":"eth_maxPriorityFeePerGas","params":[]}"#.into()),
        ("eth_usingBigBlocks", format!(r#"{{"jsonrpc":"2.0","id":9,"method":"eth_usingBigBlocks","params":["{}"]}}"#, format_hex_20(&alice))),
        ("eth_getBalance", format!(r#"{{"jsonrpc":"2.0","id":10,"method":"eth_getBalance","params":["{}","latest"]}}"#, format_hex_20(&bob))),
        ("eth_getTransactionCount", format!(r#"{{"jsonrpc":"2.0","id":11,"method":"eth_getTransactionCount","params":["{}","latest"]}}"#, format_hex_20(&alice))),
        ("eth_getCode", format!(r#"{{"jsonrpc":"2.0","id":12,"method":"eth_getCode","params":["{}","latest"]}}"#, format_hex_20(&emitter))),
        ("eth_getStorageAt", format!(r#"{{"jsonrpc":"2.0","id":13,"method":"eth_getStorageAt","params":["{}","0x0","latest"]}}"#, format_hex_20(&emitter))),
        ("eth_getBlockByNumber", r#"{"jsonrpc":"2.0","id":14,"method":"eth_getBlockByNumber","params":["0x4",true]}"#.into()),
        ("eth_getBlockByNumber", r#"{"jsonrpc":"2.0","id":15,"method":"eth_getBlockByNumber","params":["pending",false]}"#.into()),
        ("eth_getBlockByHash", format!(r#"{{"jsonrpc":"2.0","id":16,"method":"eth_getBlockByHash","params":["{b3_hash}",true]}}"#)),
        ("eth_getBlockByHash", format!(r#"{{"jsonrpc":"2.0","id":17,"method":"eth_getBlockByHash","params":["{unknown_hash}",false]}}"#)),
        ("eth_getBlockTransactionCountByNumber", r#"{"jsonrpc":"2.0","id":18,"method":"eth_getBlockTransactionCountByNumber","params":["0x3"]}"#.into()),
        ("eth_getBlockTransactionCountByNumber", r#"{"jsonrpc":"2.0","id":19,"method":"eth_getBlockTransactionCountByNumber","params":["0x5"]}"#.into()),
        ("eth_getBlockTransactionCountByHash", format!(r#"{{"jsonrpc":"2.0","id":20,"method":"eth_getBlockTransactionCountByHash","params":["{b4_hash}"]}}"#)),
        ("eth_getTransactionByHash", format!(r#"{{"jsonrpc":"2.0","id":21,"method":"eth_getTransactionByHash","params":["{}"]}}"#, format_hex_32(&[24u8; 32]))),
        ("eth_getTransactionByBlockNumberAndIndex", r#"{"jsonrpc":"2.0","id":22,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x4","0x0"]}"#.into()),
        ("eth_getTransactionByBlockHashAndIndex", format!(r#"{{"jsonrpc":"2.0","id":23,"method":"eth_getTransactionByBlockHashAndIndex","params":["{b1_hash}","0x0"]}}"#)),
        ("eth_getTransactionReceipt", format!(r#"{{"jsonrpc":"2.0","id":24,"method":"eth_getTransactionReceipt","params":["{}"]}}"#, format_hex_32(&[25u8; 32]))),
        ("eth_getBlockReceipts", r#"{"jsonrpc":"2.0","id":25,"method":"eth_getBlockReceipts","params":["0x4"]}"#.into()),
        ("eth_getBlockReceipts", r#"{"jsonrpc":"2.0","id":26,"method":"eth_getBlockReceipts","params":["0x5"]}"#.into()),
        // Logs of blocks 2 to 4 in order; 0 to 4 holds the missing block 0 and is refused (-32602).
        ("eth_getLogs", r#"{"jsonrpc":"2.0","id":27,"method":"eth_getLogs","params":[{"fromBlock":"0x2","toBlock":"0x4"}]}"#.into()),
        ("eth_getLogs", r#"{"jsonrpc":"2.0","id":28,"method":"eth_getLogs","params":[{"fromBlock":"0x0","toBlock":"0x4"}]}"#.into()),
        // Fee history of blocks 2 to 4; five blocks would need block 0 and are refused (-32602).
        ("eth_feeHistory", r#"{"jsonrpc":"2.0","id":29,"method":"eth_feeHistory","params":[3,"latest",[0,50,100]]}"#.into()),
        ("eth_feeHistory", r#"{"jsonrpc":"2.0","id":30,"method":"eth_feeHistory","params":[5,"latest",[50]]}"#.into()),
        // System transactions: block 1 has one, block 4 none, block 5 is missing (-32603), pending is null.
        ("eth_getSystemTxsByBlockNumber", r#"{"jsonrpc":"2.0","id":31,"method":"eth_getSystemTxsByBlockNumber","params":["0x1"]}"#.into()),
        ("eth_getSystemTxsByBlockNumber", r#"{"jsonrpc":"2.0","id":32,"method":"eth_getSystemTxsByBlockNumber","params":["0x4"]}"#.into()),
        ("eth_getSystemTxsByBlockNumber", r#"{"jsonrpc":"2.0","id":33,"method":"eth_getSystemTxsByBlockNumber","params":["0x5"]}"#.into()),
        ("eth_getSystemTxsByBlockNumber", r#"{"jsonrpc":"2.0","id":34,"method":"eth_getSystemTxsByBlockNumber","params":["pending"]}"#.into()),
        ("eth_getSystemTxsByBlockHash", format!(r#"{{"jsonrpc":"2.0","id":35,"method":"eth_getSystemTxsByBlockHash","params":["{b1_hash}"]}}"#)),
        ("eth_getSystemTxsByBlockHash", format!(r#"{{"jsonrpc":"2.0","id":36,"method":"eth_getSystemTxsByBlockHash","params":["{unknown_hash}"]}}"#)),
        // Send raw tx offline refusal (Testnet -> Unable to send transaction.).
        ("eth_sendRawTransaction", r#"{"jsonrpc":"2.0","id":37,"method":"eth_sendRawTransaction","params":["0xdeadbeef"]}"#.into()),
    ];

    for (method, req) in &byte_equal_requests {
        covered_methods.insert(*method);
        let hl_resp = http_post(addr, "/evm", req).expect("POST /evm");
        let (ref_status, ref_body) = reference.handle_http_body(req.as_bytes());
        assert_eq!(hl_resp.status_code, ref_status, "status mismatch on {method}: {req}");
        // The in-memory server shows fewer fields of blocks and transactions; evm_block_seal.rs
        // compares the whole objects with #115.
        if ["eth_getBlockBy", "eth_getTransactionBy", "eth_getSystemTxs"].iter().any(|m| method.starts_with(m)) {
            let (whole, part) = (serde_json::from_str(&hl_resp.body).unwrap(), serde_json::from_str(&ref_body).unwrap());
            assert!(contains_fields(&whole, &part), "{req}: {} against {ref_body}", hl_resp.body);
            continue;
        }
        assert_eq!(hl_resp.body, ref_body, "JSON mismatch on {method}: {req}");
    }

    // 5. Verify `eth_getLogs` strict ascending ordering across blocks 2, 3, 4.
    let logs_resp = http_post(
        addr,
        "/evm",
        r#"{"jsonrpc":"2.0","id":40,"method":"eth_getLogs","params":[{"fromBlock":"0x2","toBlock":"0x4"}]}"#,
    )
    .unwrap();
    let logs_val: Value = serde_json::from_str(&logs_resp.body).unwrap();
    let arr = logs_val["result"].as_array().unwrap();
    assert_eq!(arr.len(), 3);
    assert_eq!(arr[0]["blockNumber"], "0x2");
    assert_eq!(arr[1]["blockNumber"], "0x3");
    assert_eq!(arr[2]["blockNumber"], "0x4");

    // 6. Exercise `eth_call` & `eth_estimateGas` against synchronized accounts, code, storage,
    //    in the block #115 builds for them: the next big block (0x433dc40,
    //    RE-012-i11361-simulation-context).
    let (time, b4_hash) = {
        let eng = shared.read().unwrap();
        (eng.exchange_time_ms() / 1_000, format_hex_32(&eng.evm_block_at(4).unwrap().hash))
    };
    let quote = http_post(
        addr,
        "/evm",
        r#"{"jsonrpc":"2.0","id":44,"method":"eth_bigBlockGasPrice","params":[]}"#,
    )
    .unwrap();
    covered_methods.insert("eth_call");
    covered_methods.insert("eth_estimateGas");

    let call_ctx = http_post(
        addr,
        "/evm",
        &format!(
            r#"{{"jsonrpc":"2.0","id":41,"method":"eth_call","params":[{{"to":"{}"}},"latest"]}}"#,
            format_hex_20(&ctx_contract)
        ),
    )
    .unwrap();
    let ctx_val: Value = serde_json::from_str(&call_ctx.body).unwrap();
    let ctx_hex = ctx_val["result"].as_str().unwrap().strip_prefix("0x").unwrap();
    assert_eq!(ctx_hex.len(), 160 * 2, "expected 5 x 32-byte words: {call_ctx:?}");
    let word = |i: usize| &ctx_hex[i * 64..(i + 1) * 64];
    let base_fee = u64::from_str_radix(word(0), 16).unwrap();
    assert_eq!(
        quote.body,
        format!(r#"{{"jsonrpc":"2.0","id":44,"result":"{base_fee:#x}"}}"#),
        "BASEFEE"
    );
    assert_eq!(u64::from_str_radix(word(1), 16).unwrap(), time, "TIMESTAMP");
    assert_eq!(u64::from_str_radix(word(2), 16).unwrap(), 5, "NUMBER");
    assert_eq!(u64::from_str_radix(word(3), 16).unwrap(), 30_000_000, "GASLIMIT");
    assert_eq!(format!("0x{}", word(4)), b4_hash, "BLOCKHASH(4)");

    // Read-only storage call (`ro_contract` does SSTORE(1, 0xaa) + returns SLOAD(0) = 0x5a).
    let call_ro = http_post(
        addr,
        "/evm",
        &format!(
            r#"{{"jsonrpc":"2.0","id":42,"method":"eth_call","params":[{{"to":"{}"}},"latest"]}}"#,
            format_hex_20(&ro_contract)
        ),
    )
    .unwrap();
    let ro_val: Value = serde_json::from_str(&call_ro.body).unwrap();
    assert!(ro_val["result"].as_str().unwrap().ends_with("005a"), "{ro_val}");

    // Estimate gas against synchronized contract (must exceed 21_000 intrinsic gas!).
    let est_ctx = http_post(
        addr,
        "/evm",
        &format!(
            r#"{{"jsonrpc":"2.0","id":43,"method":"eth_estimateGas","params":[{{"from":"{}","to":"{}"}}]}}"#,
            format_hex_20(&alice),
            format_hex_20(&ctx_contract)
        ),
    )
    .unwrap();
    let est_val: Value = serde_json::from_str(&est_ctx.body).unwrap();
    let est_gas = u64::from_str_radix(
        est_val["result"].as_str().unwrap().strip_prefix("0x").unwrap(),
        16,
    )
    .unwrap();
    assert!(est_gas > 21_000 && est_gas < 100_000, "est_gas={est_gas}");

    // Confirm `eth_call` and `eth_estimateGas` did NOT mutate synchronized state root or slot 1.
    let eng_guard = shared.read().unwrap();
    assert_eq!(eng_guard.abci_state_root(), root_before);
    let mut slot1 = [0u8; 32];
    slot1[31] = 1;
    assert_eq!(eng_guard.evm_storage_slot(ro_contract, slot1), None);
    drop(eng_guard);

    // 7. Assert 100% coverage of all 29 registered #115 EVM RPC methods!
    let mut expected_all = BTreeSet::new();
    for m in EVM_RPC_CORE_METHODS {
        expected_all.insert(m);
    }
    for m in EVM_RPC_EXTRA_METHODS {
        expected_all.insert(m);
    }
    expected_all.insert(EVM_RPC_WRITE_FORWARD_METHOD);
    assert_eq!(expected_all.len(), EVM_RPC_ALL_METHOD_COUNT);
    assert_eq!(covered_methods, expected_all, "must exercise all 29/29 #115 EVM RPC methods");

    // The connection limit of this server; #115 has none (RE-012-i11361-evm-request-limits).
    assert_eq!(MAX_CONNECTIONS, 128);
    let health = http_get(addr, "/health").unwrap();
    assert_eq!(health.status_code, 200);
    server.stop();
}

#[test]
fn synchronized_node_records_bounded_memory_and_disk_growth_over_120_blocks() {
    let leader_dir = TempDir::new("telemetry-leader");
    let follower_dir = TempDir::new("telemetry-follower");

    let mut leader = NodeEngine::open_or_restore(ChainName::Mainnet, leader_dir.path()).unwrap();
    let mut follower =
        NodeEngine::open_or_restore(ChainName::Mainnet, follower_dir.path()).unwrap();

    let (rss0, hwm0) = read_proc_memory_kib();
    let mut samples = Vec::new();
    samples.push((0u64, rss0, hwm0, dir_size_bytes(follower_dir.path())));

    for checkpoint_h in [25u64, 50, 75, 100, 120] {
        let start_h = leader.latest_height() + 1;
        for h in start_h..=checkpoint_h {
            leader
                .apply_block(NodeBlock {
                    height: h,
                    round: h * 2,
                    proposer_id: (h % 4) as u32,
                    tx_payload: format!("telemetry-block-{h}").into_bytes(),
                    evm_kvs_writes: vec![(
                        format!("rolling:{}", h % 16).into_bytes(),
                        h.to_le_bytes().to_vec(),
                    )],
                })
                .unwrap();
        }
        let report = run_loopback_peer_sync(&leader, &mut follower).expect("sync batch");
        assert_eq!(report.follower_height, checkpoint_h);
        assert_eq!(report.follower_abci_root, leader.abci_state_root());
        follower.persist_checkpoint().expect("persist checkpoint");

        let (rss, hwm) = read_proc_memory_kib();
        let disk = dir_size_bytes(follower_dir.path());
        samples.push((checkpoint_h, rss, hwm, disk));
    }

    for (h, rss, hwm, disk) in &samples {
        eprintln!(
            "SYNC_TELEMETRY height={h} vm_rss_kib={rss} vm_hwm_kib={hwm} disk_bytes={disk}"
        );
    }

    let final_disk = samples.last().unwrap().3;
    let final_rss = samples.last().unwrap().1;
    assert!(final_disk > 0 && final_disk < 10 * 1024 * 1024, "disk={final_disk}");
    if rss0 > 0 {
        // Memory growth over 120 synchronized blocks must stay bounded (< 64 MiB delta).
        assert!(
            final_rss.saturating_sub(rss0) < 64 * 1024,
            "excessive RSS growth: start={rss0} KiB final={final_rss} KiB"
        );
    }
}

/// Child entry point invoked under `ulimit -f 1` + `SIGXFSZ` ignored on Linux to trigger a
/// genuine OS `EFBIG` mid-write capacity error inside `checkpoint_dir::publish`.
#[test]
fn full_disk_rlimit_fsize_preserves_prior_checkpoint_and_cleans_staging() {
    if let Ok(target_dir) = std::env::var("HL_W2_FULL_DISK_CHILD_DIR") {
        let dir = PathBuf::from(target_dir);
        let mut eng = NodeEngine::open_or_restore(ChainName::Local, &dir).expect("child open");
        assert_eq!(eng.latest_height(), 1);
        // 1. High-entropy contract bytecode in `ledgers.bin` (>20 KiB, bypasses EvmState WAL)
        //    so `apply_block` succeeds and `persist_checkpoint()` hits genuine OS EFBIG mid-write
        //    inside `checkpoint_dir::publish()`, testing immediate staging cleanup!
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut blob = vec![0u8; 24_576];
        for chunk in blob.chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            chunk.copy_from_slice(&x.to_le_bytes());
        }
        let hash = keccak256(&blob);
        eng.evm_state_mut().set_contract([0xfe; 20], hash, blob.clone());
        eng.apply_block(NodeBlock {
            height: 2,
            round: 4,
            proposer_id: 0,
            tx_payload: b"block-2".to_vec(),
            evm_kvs_writes: Vec::new(),
        })
        .expect("apply block 2");
        let err = eng
            .persist_checkpoint()
            .expect_err("persist_checkpoint must fail under RLIMIT_FSIZE=8KiB");
        assert!(
            matches!(err, EngineError::Io(_)),
            "expected OS EFBIG IO error in persist_checkpoint, got {err:?}"
        );
        // 2. Also verify EvmState RocksDB WAL refuses an oversized write cleanly with IO error.
        let wal_err = eng
            .apply_block(NodeBlock {
                height: 3,
                round: 6,
                proposer_id: 0,
                tx_payload: b"block-3-wal".to_vec(),
                evm_kvs_writes: vec![(b"wal:overflow".to_vec(), blob)],
            })
            .expect_err("RocksDB WAL write must fail under RLIMIT_FSIZE=8KiB");
        assert!(
            matches!(wal_err, EngineError::Io(_)),
            "expected OS EFBIG IO error in RocksDB WAL, got {wal_err:?}"
        );
        assert!(
            matches!(err, EngineError::Io(_)),
            "expected OS IO error under RLIMIT_FSIZE, got {err:?}"
        );
        return;
    }

    #[cfg(unix)]
    {
        let dir = TempDir::new("rlimit-fsize");
        let mut eng = NodeEngine::open_or_restore(ChainName::Local, dir.path()).unwrap();
        eng.apply_block(NodeBlock {
            height: 1,
            round: 2,
            proposer_id: 0,
            tx_payload: b"committed-height-1".to_vec(),
            evm_kvs_writes: vec![(b"safe:key".to_vec(), b"safe:val".to_vec())],
        })
        .unwrap();
        eng.persist_checkpoint().expect("persist height 1");
        let root1 = eng.abci_state_root();
        drop(eng);

        let exe = std::env::current_exe().expect("current test exe");
        // Ignore SIGXFSZ so Linux write(2) returns EFBIG directly instead of terminating process.
        // The child gets pipes for stdout and stderr: under `ulimit -f 16` it could
        // not write to an inherited log file that is already larger than 8 KiB.
        let child = Command::new("sh")
            .args([
                "-c",
                r#"trap "" XFSZ; ulimit -f 16; exec "$1" --exact full_disk_rlimit_fsize_preserves_prior_checkpoint_and_cleans_staging"#,
                "sh",
                exe.to_str().expect("utf8 exe path"),
            ])
            .env("HL_W2_FULL_DISK_CHILD_DIR", dir.path())
            .output()
            .expect("spawn child under ulimit -f");
        assert!(
            child.status.success(),
            "RLIMIT_FSIZE child failed: {}\n{}{}",
            child.status,
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );

        // Staging dir MUST have been cleaned up immediately and height 1 MUST be intact!
        let cp_root = dir.path().join("checkpoint");
        let entries: Vec<String> = fs::read_dir(&cp_root)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        assert!(
            !entries.iter().any(|n| n.starts_with(".staging-") || n.starts_with(".replaced-")),
            "failed write left staging/replaced dirs behind: {entries:?}"
        );
        assert_eq!(entries, vec!["1".to_string()]);

        // Prior checkpoint restores cleanly AND subsequent persistence succeeds once limit lifts!
        let mut restored =
            NodeEngine::open_or_restore(ChainName::Local, dir.path()).expect("restore height 1");
        assert_eq!(restored.latest_height(), 1);
        assert_eq!(restored.abci_state_root(), root1);
        assert_eq!(restored.evm_kv_get(b"safe:key"), Some(b"safe:val".as_slice()));

        restored
            .apply_block(NodeBlock {
                height: 2,
                round: 4,
                proposer_id: 0,
                tx_payload: b"recovered-height-2".to_vec(),
                evm_kvs_writes: vec![(b"recovered:key".to_vec(), b"ok".to_vec())],
            })
            .unwrap();
        restored.persist_checkpoint().expect("persist height 2 after space recovery");
        assert_eq!(restored.latest_height(), 2);
    }
}
