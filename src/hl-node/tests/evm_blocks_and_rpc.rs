//! End-to-end integration tests for real HyperEVM block/header/receipt/log
//! persistence on `NodeEngine` (`EvmBlockStore` + `evm_blocks.bin`) and `#115`-grounded
//! `/evm` JSON-RPC serving across all wired methods.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use evm_rpc::{create_address, gas_price::gas_price_quote, logs_bloom};
use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20, format_hex_32};
use hl_node::evm::{
    EvmAccountRecord, ExecutorConfig, ExitKind, HyperEvmSpecId, L1Effect, Transaction, TxKind,
    U256, keccak256,
};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use serde_json::Value;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hl-node-evm-blocks-rpc-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn post_rpc(addr: SocketAddr, body: &str) -> Value {
    let resp = http_post(addr, "/evm", body).expect("POST /evm");
    assert_eq!(resp.status_code, 200, "unexpected HTTP status: {}", resp.body);
    serde_json::from_str(&resp.body).unwrap_or_else(|e| {
        panic!("invalid JSON response ({e}): {}", resp.body);
    })
}

fn start_server(engine: NodeEngine) -> (Arc<RwLock<NodeEngine>>, LocalHttpServer) {
    let shared = Arc::new(RwLock::new(engine));
    let server = LocalHttpServer::start(
        Arc::clone(&shared),
        HttpServerConfig {
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            serve_info: false,
            serve_evm_rpc: true,
        },
    )
    .expect("start server");
    (shared, server)
}

fn advance_height(eng: &mut NodeEngine, height: u64) {
    eng.apply_block(NodeBlock {
        height,
        round: height * 2,
        proposer_id: (height % 4) as u32,
        tx_payload: format!("abci-blk-{height}").into_bytes(),
        evm_kvs_writes: Vec::new(),
    })
    .expect("apply_block");
}

/// Wrap `runtime` bytes into minimal CREATE initcode using `CODECOPY` + `RETURN`.
fn wrap_initcode(runtime: &[u8]) -> Vec<u8> {
    assert!(runtime.len() <= 0xffff);
    let mut init = Vec::with_capacity(16 + runtime.len());
    let len = runtime.len() as u16;
    init.push(0x61); // PUSH2 len
    init.extend_from_slice(&len.to_be_bytes());
    init.push(0x60); // PUSH1 offset = 14
    init.push(14);
    init.push(0x60); // PUSH1 destOffset = 0
    init.push(0);
    init.push(0x39); // CODECOPY
    init.push(0x61); // PUSH2 len
    init.extend_from_slice(&len.to_be_bytes());
    init.push(0x60); // PUSH1 0
    init.push(0);
    init.push(0xf3); // RETURN
    assert_eq!(init.len(), 14);
    init.extend_from_slice(runtime);
    init
}

const TOPIC_0: [u8; 32] = [0x10; 32];
const TOPIC_1: [u8; 32] = [0x20; 32];
const TOPIC_2: [u8; 32] = [0x30; 32];
const TOPIC_3: [u8; 32] = [0x40; 32];
const TOPIC_ALT: [u8; 32] = [0x50; 32];

/// Runtime bytecode that:
/// - Writes `0x42` into storage slot `1`,
/// - Stores `0xdeadbeef` in memory `[28..32]`,
/// - Emits `LOG0`, `LOG1(T0)`, `LOG2(T0, T1)`, `LOG3(T0, T1, T2)`, and `LOG4(T0, T1, T2, T3)`
///   with 4-byte data `0xdeadbeef`,
/// - Stops cleanly.
fn log0_to_log4_sstore_runtime() -> Vec<u8> {
    let mut c = Vec::new();
    // SSTORE(slot=1, value=0x42)
    c.extend_from_slice(&[0x60, 0x42, 0x60, 0x01, 0x55]);
    // MSTORE(0, 0xdeadbeef) -> bytes [28..32] = 0xdeadbeef
    c.extend_from_slice(&[0x63, 0xde, 0xad, 0xbe, 0xef, 0x60, 0x00, 0x52]);
    // LOG0(offset=28, size=4)
    c.extend_from_slice(&[0x60, 0x04, 0x60, 0x1c, 0xa0]);
    // LOG1(offset=28, size=4, T0)
    c.push(0x7f);
    c.extend_from_slice(&TOPIC_0);
    c.extend_from_slice(&[0x60, 0x04, 0x60, 0x1c, 0xa1]);
    // LOG2(offset=28, size=4, T0, T1) -> push T1, T0, size, offset
    c.push(0x7f);
    c.extend_from_slice(&TOPIC_1);
    c.push(0x7f);
    c.extend_from_slice(&TOPIC_0);
    c.extend_from_slice(&[0x60, 0x04, 0x60, 0x1c, 0xa2]);
    // LOG3(offset=28, size=4, T0, T1, T2)
    c.push(0x7f);
    c.extend_from_slice(&TOPIC_2);
    c.push(0x7f);
    c.extend_from_slice(&TOPIC_1);
    c.push(0x7f);
    c.extend_from_slice(&TOPIC_0);
    c.extend_from_slice(&[0x60, 0x04, 0x60, 0x1c, 0xa3]);
    // LOG4(offset=28, size=4, T0, T1, T2, T3)
    c.push(0x7f);
    c.extend_from_slice(&TOPIC_3);
    c.push(0x7f);
    c.extend_from_slice(&TOPIC_2);
    c.push(0x7f);
    c.extend_from_slice(&TOPIC_1);
    c.push(0x7f);
    c.extend_from_slice(&TOPIC_0);
    c.extend_from_slice(&[0x60, 0x04, 0x60, 0x1c, 0xa4]);
    // STOP
    c.push(0x00);
    c
}

/// Runtime bytecode that emits a LOG1(TOPIC_ALT) and then REVERTs (proving reverted logs vanish).
fn log_then_revert_runtime() -> Vec<u8> {
    let mut c = Vec::new();
    c.push(0x7f);
    c.extend_from_slice(&TOPIC_ALT);
    c.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xa1]);
    c.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]);
    c
}

/// Runtime bytecode that returns `BLOCKHASH(calldataload(0))` (32 bytes).
fn blockhash_reader_runtime() -> Vec<u8> {
    vec![
        0x60, 0x00, 0x35, // PUSH1 0; CALLDATALOAD
        0x40,             // BLOCKHASH
        0x60, 0x00, 0x52, // PUSH1 0; MSTORE
        0x60, 0x20, 0x60, 0x00, 0xf3, // RETURN(0, 32)
    ]
}

fn parse_u64_hex(s: &str) -> u64 {
    u64::from_str_radix(s.strip_prefix("0x").expect("0x prefix"), 16).expect("hex u64")
}

fn parse_u128_hex(s: &str) -> u128 {
    u128::from_str_radix(s.strip_prefix("0x").expect("0x prefix"), 16).expect("hex u128")
}

#[test]
fn executed_hyperevm_blocks_serve_all_wired_evm_rpc_methods_and_persist_across_restart() {
    let dir = TempDir::new("full-e2e");
    let alice = [0xa1u8; 20];
    let bob = [0xb2u8; 20];
    let charlie = [0xc3u8; 20];
    let reverter = [0xd4u8; 20];
    let bh_reader = [0xe5u8; 20];

    let emitter_runtime = log0_to_log4_sstore_runtime();
    let expected_deployed_addr = create_address(&alice, 1);

    let tx_b1_transfer_hash = [0x11u8; 32];
    let tx_b1_create_hash = [0x12u8; 32];
    let tx_b2_emit_hash = [0x21u8; 32];

    let (root_before_restart, b1_hash, b2_hash, b3_hash, b2_rev_hash, b2_charlie_hash, before_replies) = {
        let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
        {
            let mut st = eng.evm_state_mut();
            st.set_account(
                alice,
                EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
            );
            let rev_code = log_then_revert_runtime();
            st.set_contract(reverter, keccak256(&rev_code), rev_code);
            let bh_code = blockhash_reader_runtime();
            st.set_contract(bh_reader, keccak256(&bh_code), bh_code);
        }

        let mut sink: Vec<L1Effect> = Vec::new();
        let cfg = ExecutorConfig { chain_id: 998, ..ExecutorConfig::default() };

        // ---- Block 1 (Small, 3M gas, base_fee = 100_000_000 wei) ----
        advance_height(&mut eng, 1);
        let mut tx1_0 = Transaction::legacy(
            alice,
            TxKind::Call(bob),
            0,
            U256::from_u64(12_345),
            Vec::new(),
            50_000,
            U256::from_u64(250_000_000),
        );
        tx1_0.hash = tx_b1_transfer_hash;
        let tx1_1 = Transaction {
            caller: alice,
            kind: TxKind::Create,
            nonce: 1,
            value: U256::ZERO,
            data: wrap_initcode(&emitter_runtime),
            gas_limit: 500_000,
            max_fee_per_gas: U256::from_u64(400_000_000),
            max_priority_fee_per_gas: U256::from_u64(75_000_000),
            access_list: Vec::new(),
            hash: tx_b1_create_hash,
            envelope: None,
        };
        // Rejected tx (wrong nonce 99): must be excluded from stored block/txs/receipts.
        let mut tx1_rejected = Transaction::legacy(
            alice,
            TxKind::Call(bob),
            99,
            U256::from_u64(1),
            Vec::new(),
            21_000,
            U256::from_u64(200_000_000),
        );
        tx1_rejected.hash = [0x99; 32];

        let out1 = eng
            .build_small_evm_block_and_apply_l1_effects(
                1_700_000_100,
                100_000_000,
                HyperEvmSpecId::Prague,
                cfg.clone(),
                &[tx1_0, tx1_1, tx1_rejected],
                None,
                &|_, _| false,
                &mut sink,
            )
            .unwrap();
        assert_eq!(out1.receipts.len(), 2);
        assert_eq!(out1.rejected.len(), 1);
        assert_eq!(out1.receipts[1].1.contract_address, Some(expected_deployed_addr));

        // ---- Block 2 (Big, 30M gas, base_fee = 200_000_000 wei) ----
        advance_height(&mut eng, 2);
        let tx2_0 = Transaction {
            caller: alice,
            kind: TxKind::Call(expected_deployed_addr),
            nonce: 2,
            value: U256::ZERO,
            data: vec![0xca, 0xfe],
            gas_limit: 500_000,
            max_fee_per_gas: U256::from_u64(500_000_000),
            max_priority_fee_per_gas: U256::from_u64(80_000_000),
            access_list: Vec::new(),
            hash: tx_b2_emit_hash,
            envelope: None,
        };
        // Reverted tx with default zero hash (verifies deterministic hash derivation + status 0x0).
        let tx2_1 = Transaction::legacy(
            alice,
            TxKind::Call(reverter),
            3,
            U256::ZERO,
            Vec::new(),
            100_000,
            U256::from_u64(300_000_000),
        );
        // Second zero-hash tx in the same block (must derive a DISTINCT hash from tx2_1!).
        let tx2_2 = Transaction::legacy(
            alice,
            TxKind::Call(charlie),
            4,
            U256::from_u64(5_000),
            Vec::new(),
            30_000,
            U256::from_u64(350_000_000),
        );
        let out2 = eng
            .build_big_evm_block_and_apply_l1_effects(
                1_700_000_102,
                200_000_000,
                HyperEvmSpecId::Prague,
                cfg.clone(),
                &[tx2_0, tx2_1, tx2_2],
                None,
                &|_, _| false,
                &mut sink,
            )
            .unwrap();
        assert_eq!(out2.receipts.len(), 3);
        assert_eq!(out2.receipts[0].1.exit, ExitKind::Success);
        assert_eq!(out2.receipts[0].1.logs.len(), 5);
        assert_eq!(out2.receipts[1].1.exit, ExitKind::Revert);
        assert!(out2.receipts[1].1.logs.is_empty());
        assert_eq!(out2.receipts[2].1.exit, ExitKind::Success);

        // ---- Block 3 (Small, empty 0-tx block, base_fee = 150_000_000 wei) ----
        advance_height(&mut eng, 3);
        let out3 = eng
            .build_small_evm_block_and_apply_l1_effects(
                1_700_000_103,
                150_000_000,
                HyperEvmSpecId::Prague,
                cfg,
                &[],
                None,
                &|_, _| false,
                &mut sink,
            )
            .unwrap();
        assert_eq!(out3.gas_used, 0);
        assert!(out3.receipts.is_empty());

        let b1 = eng.evm_block_at(1).unwrap().clone();
        let b2 = eng.evm_block_at(2).unwrap().clone();
        let b3 = eng.evm_block_at(3).unwrap().clone();
        assert_ne!(b1.hash, eng.block_digest_at_height(1).unwrap());
        assert_eq!(b2.parent_hash, b1.hash);
        assert_eq!(b3.parent_hash, b2.hash);
        assert_ne!(b2.transactions[1].hash, [0; 32]);
        assert_ne!(b2.transactions[2].hash, [0; 32]);
        assert_ne!(b2.transactions[1].hash, b2.transactions[2].hash);

        let root_before = eng.abci_state_root();
        let state_before = eng.evm_state().clone();
        eng.persist_checkpoint().expect("persist checkpoint");

        let (shared, server) = start_server(eng);
        let addr = server.local_addr();

        // 1. eth_getBalance & eth_getTransactionCount & eth_getCode & eth_getStorageAt at tip.
        let bob_bal = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["{}","latest"]}}"#, format_hex_20(&bob)),
        );
        assert_eq!(bob_bal["result"], format!("0x{:x}", 12_345u64));

        // Named params + tip block hash on eth_getBalance.
        let charlie_bal = post_rpc(
            addr,
            &format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getBalance","params":{{"address":"{}","blockId":"{}"}}}}"#,
                format_hex_20(&charlie),
                format_hex_32(&b3.hash),
            ),
        );
        assert_eq!(charlie_bal["result"], format!("0x{:x}", 5_000u64));

        let alice_bal = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":3,"method":"eth_getBalance","params":["{}"]}}"#, format_hex_20(&alice)),
        );
        assert!(parse_u128_hex(alice_bal["result"].as_str().unwrap()) < 10u128.pow(20));

        let alice_nonce = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":4,"method":"eth_getTransactionCount","params":["{}","latest"]}}"#, format_hex_20(&alice)),
        );
        assert_eq!(alice_nonce["result"], "0x5");

        let deployed_code = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":5,"method":"eth_getCode","params":["{}","latest"]}}"#, format_hex_20(&expected_deployed_addr)),
        );
        let expected_code_hex: String =
            format!("0x{}", emitter_runtime.iter().map(|b| format!("{b:02x}")).collect::<String>());
        assert_eq!(deployed_code["result"], expected_code_hex);

        let stored_slot1 = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":6,"method":"eth_getStorageAt","params":["{}","0x1","latest"]}}"#, format_hex_20(&expected_deployed_addr)),
        );
        let mut expected_slot = [0u8; 32];
        expected_slot[31] = 0x42;
        assert_eq!(stored_slot1["result"], format_hex_32(&expected_slot));

        // 2. eth_getBlockByNumber (false & true) & eth_getBlockByHash (false & true).
        let rpc_b1_hashes = post_rpc(
            addr,
            r#"{"jsonrpc":"2.0","id":10,"method":"eth_getBlockByNumber","params":["0x1",false]}"#,
        );
        assert_eq!(rpc_b1_hashes["result"]["number"], "0x1");
        assert_eq!(rpc_b1_hashes["result"]["hash"], format_hex_32(&b1.hash));
        assert_eq!(rpc_b1_hashes["result"]["parentHash"], format_hex_32(&[0; 32]));
        assert_eq!(rpc_b1_hashes["result"]["logsBloom"], format!("0x{}", "00".repeat(256)));
        assert_eq!(rpc_b1_hashes["result"]["timestamp"], format!("0x{:x}", 1_700_000_100u64));
        assert_eq!(rpc_b1_hashes["result"]["gasLimit"], format!("0x{:x}", 3_000_000u64));
        assert_eq!(rpc_b1_hashes["result"]["gasUsed"], format!("0x{:x}", out1.gas_used));
        assert_eq!(rpc_b1_hashes["result"]["baseFeePerGas"], format!("0x{:x}", 100_000_000u64));
        assert_eq!(
            rpc_b1_hashes["result"]["transactions"],
            serde_json::json!([format_hex_32(&tx_b1_transfer_hash), format_hex_32(&tx_b1_create_hash)])
        );

        let rpc_b1_by_hash_full = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":11,"method":"eth_getBlockByHash","params":["{}",true]}}"#, format_hex_32(&b1.hash)),
        );
        let b1_full_txs = rpc_b1_by_hash_full["result"]["transactions"].as_array().unwrap();
        assert_eq!(b1_full_txs.len(), 2);
        assert_eq!(b1_full_txs[0]["hash"], format_hex_32(&tx_b1_transfer_hash));
        assert_eq!(b1_full_txs[0]["to"], format_hex_20(&bob));
        assert_eq!(b1_full_txs[0]["value"], format!("0x{:x}", 12_345u64));
        assert_eq!(b1_full_txs[1]["hash"], format_hex_32(&tx_b1_create_hash));
        assert_eq!(b1_full_txs[1]["to"], Value::Null);
        assert_eq!(b1_full_txs[1]["gasPrice"], format!("0x{:x}", 175_000_000u64));

        // 3. eth_getBlockTransactionCountByNumber & ByHash.
        let cnt_b2_num = post_rpc(
            addr,
            r#"{"jsonrpc":"2.0","id":12,"method":"eth_getBlockTransactionCountByNumber","params":["0x2"]}"#,
        );
        assert_eq!(cnt_b2_num["result"], "0x3");
        let cnt_b2_hash = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":13,"method":"eth_getBlockTransactionCountByHash","params":["{}"]}}"#, format_hex_32(&b2.hash)),
        );
        assert_eq!(cnt_b2_hash["result"], "0x3");
        let cnt_b3_empty = post_rpc(
            addr,
            r#"{"jsonrpc":"2.0","id":14,"method":"eth_getBlockTransactionCountByNumber","params":["latest"]}"#,
        );
        assert_eq!(cnt_b3_empty["result"], "0x0");

        // 4. eth_getTransactionByHash / ByBlockNumberAndIndex / ByBlockHashAndIndex.
        let tx_by_hash = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":15,"method":"eth_getTransactionByHash","params":["{}"]}}"#, format_hex_32(&tx_b2_emit_hash)),
        );
        let tx_by_num_idx = post_rpc(
            addr,
            r#"{"jsonrpc":"2.0","id":16,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x2","0x0"]}"#,
        );
        let tx_by_hash_idx = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":17,"method":"eth_getTransactionByBlockHashAndIndex","params":["{}","0x0"]}}"#, format_hex_32(&b2.hash)),
        );
        assert_eq!(tx_by_hash["result"], tx_by_num_idx["result"]);
        assert_eq!(tx_by_hash["result"], tx_by_hash_idx["result"]);
        assert_eq!(tx_by_hash["result"]["blockNumber"], "0x2");
        assert_eq!(tx_by_hash["result"]["transactionIndex"], "0x0");
        assert_eq!(tx_by_hash["result"]["input"], "0xcafe");
        // Rejected tx hash must NOT be found.
        let rejected_lookup = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":18,"method":"eth_getTransactionByHash","params":["{}"]}}"#, format_hex_32(&[0x99; 32])),
        );
        assert_eq!(rejected_lookup["result"], Value::Null);

        // 5. eth_getTransactionReceipt & eth_getBlockReceipts.
        let rcpt_create = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":20,"method":"eth_getTransactionReceipt","params":["{}"]}}"#, format_hex_32(&tx_b1_create_hash)),
        );
        assert_eq!(rcpt_create["result"]["type"], "0x2");
        assert_eq!(rcpt_create["result"]["status"], "0x1");
        assert_eq!(rcpt_create["result"]["to"], Value::Null);
        assert_eq!(rcpt_create["result"]["contractAddress"], format_hex_20(&expected_deployed_addr));
        assert_eq!(rcpt_create["result"]["effectiveGasPrice"], format!("0x{:x}", 175_000_000u64));
        assert_eq!(rcpt_create["result"]["gasUsed"], format!("0x{:x}", out1.receipts[1].1.gas_used));
        assert_eq!(rcpt_create["result"]["cumulativeGasUsed"], format!("0x{:x}", out1.gas_used));

        let rcpt_emit = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":21,"method":"eth_getTransactionReceipt","params":["{}"]}}"#, format_hex_32(&tx_b2_emit_hash)),
        );
        assert_eq!(rcpt_emit["result"]["type"], "0x2");
        assert_eq!(rcpt_emit["result"]["status"], "0x1");
        assert_eq!(rcpt_emit["result"]["effectiveGasPrice"], format!("0x{:x}", 280_000_000u64));
        let emit_logs = rcpt_emit["result"]["logs"].as_array().unwrap();
        assert_eq!(emit_logs.len(), 5);
        for (i, log) in emit_logs.iter().enumerate() {
            assert_eq!(log["address"], format_hex_20(&expected_deployed_addr));
            assert_eq!(log["topics"].as_array().unwrap().len(), i);
            assert_eq!(log["data"], "0xdeadbeef");
            assert_eq!(log["blockHash"], format_hex_32(&b2.hash));
            assert_eq!(log["blockNumber"], "0x2");
            assert_eq!(log["blockTimestamp"], format!("0x{:x}", 1_700_000_102u64));
            assert_eq!(log["transactionHash"], format_hex_32(&tx_b2_emit_hash));
            assert_eq!(log["transactionIndex"], "0x0");
            assert_eq!(log["logIndex"], format!("0x{i:x}"));
            assert_eq!(log["removed"], false);
        }
        let expected_bloom = logs_bloom(&b2.rpc_receipt(0).unwrap().logs);
        let expected_bloom_hex = format!(
            "0x{}",
            expected_bloom.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        assert_eq!(rcpt_emit["result"]["logsBloom"], expected_bloom_hex);
        // Only the first transaction committed logs. The reverted log must leave no bits.
        let rpc_b2_full = post_rpc(
            addr,
            r#"{"jsonrpc":"2.0","id":35,"method":"eth_getBlockByNumber","params":["0x2",true]}"#,
        );
        assert_eq!(rpc_b2_full["result"]["logsBloom"], expected_bloom_hex);

        // Reverted tx receipt: status 0x0, empty logs, accurate per-tx gasUsed delta!
        let rcpt_rev = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":22,"method":"eth_getTransactionReceipt","params":["{}"]}}"#, format_hex_32(&b2.transactions[1].hash)),
        );
        assert_eq!(rcpt_rev["result"]["status"], "0x0");
        assert_eq!(rcpt_rev["result"]["logs"].as_array().unwrap().len(), 0);
        assert_eq!(rcpt_rev["result"]["gasUsed"], format!("0x{:x}", out2.receipts[1].1.gas_used));
        assert_eq!(
            rcpt_rev["result"]["cumulativeGasUsed"],
            format!("0x{:x}", out2.receipts[1].1.cumulative_gas_used)
        );

        let b2_receipts_by_num = post_rpc(
            addr,
            r#"{"jsonrpc":"2.0","id":23,"method":"eth_getBlockReceipts","params":["0x2"]}"#,
        );
        let b2_receipts_by_hash = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":24,"method":"eth_getBlockReceipts","params":["{}"]}}"#, format_hex_32(&b2.hash)),
        );
        let b2_receipts_eip1898 = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":25,"method":"eth_getBlockReceipts","params":[{{"blockHash":"{}"}}]}}"#, format_hex_32(&b2.hash)),
        );
        assert_eq!(b2_receipts_by_num["result"], b2_receipts_by_hash["result"]);
        assert_eq!(b2_receipts_by_num["result"], b2_receipts_eip1898["result"]);
        assert_eq!(b2_receipts_by_num["result"].as_array().unwrap().len(), 3);
        assert_eq!(b2_receipts_by_num["result"][0], rcpt_emit["result"]);
        assert_eq!(b2_receipts_by_num["result"][1], rcpt_rev["result"]);

        let b3_receipts = post_rpc(
            addr,
            r#"{"jsonrpc":"2.0","id":26,"method":"eth_getBlockReceipts","params":["latest"]}"#,
        );
        assert_eq!(b3_receipts["result"], serde_json::json!([]));

        // 6. eth_getLogs over 0x1..=0x3 returns exactly the 5 LOG0..LOG4 events from block 2 (none from reverted tx!).
        let all_logs = post_rpc(
            addr,
            r#"{"jsonrpc":"2.0","id":30,"method":"eth_getLogs","params":[{"fromBlock":"0x1","toBlock":"0x3"}]}"#,
        );
        assert_eq!(all_logs["result"], rcpt_emit["result"]["logs"]);

        // 7. eth_feeHistory across blocks 1..=3 with weighted reward percentiles [0, 50, 100].
        let fh = post_rpc(
            addr,
            r#"{"jsonrpc":"2.0","id":31,"method":"eth_feeHistory","params":[3,"latest",[0,50,100]]}"#,
        );
        assert_eq!(fh["result"]["oldestBlock"], "0x1");
        let base_fees = fh["result"]["baseFeePerGas"].as_array().unwrap();
        assert_eq!(base_fees.len(), 4);
        assert_eq!(base_fees[0], format!("0x{:x}", 100_000_000u64));
        assert_eq!(base_fees[1], format!("0x{:x}", 200_000_000u64));
        assert_eq!(base_fees[2], format!("0x{:x}", 150_000_000u64));
        // Empty block 3 has gas_used=0 -> next base fee = 150_000_000 - 150_000_000 / 8 = 131_250_000.
        assert_eq!(base_fees[3], format!("0x{:x}", 131_250_000u64));
        let ratios = fh["result"]["gasUsedRatio"].as_array().unwrap();
        assert_eq!(ratios.len(), 3);
        assert!((ratios[0].as_f64().unwrap() - (out1.gas_used as f64 / 3_000_000.0)).abs() < 1e-12);
        assert!((ratios[1].as_f64().unwrap() - (out2.gas_used as f64 / 30_000_000.0)).abs() < 1e-12);
        assert_eq!(ratios[2].as_f64().unwrap(), 0.0);
        let rewards = fh["result"]["reward"].as_array().unwrap();
        assert_eq!(rewards.len(), 3);
        // Block 1: tx0 tip=150M (21k gas), tx1 tip=75M (higher gas) -> p0=75M, p100=150M.
        assert_eq!(rewards[0][0], format!("0x{:x}", 75_000_000u64));
        assert_eq!(rewards[0][2], format!("0x{:x}", 150_000_000u64));
        // Block 2: tx0 tip=80M, tx1 tip=100M, tx2 tip=150M -> p0=80M, p100=150M.
        assert_eq!(rewards[1][0], format!("0x{:x}", 80_000_000u64));
        assert_eq!(rewards[1][2], format!("0x{:x}", 150_000_000u64));
        // Block 3: empty -> all zeros.
        assert_eq!(rewards[2], serde_json::json!(["0x0", "0x0", "0x0"]));

        // 8. eth_gasPrice (small lane, parent = block 3) & eth_bigBlockGasPrice (big lane, parent = block 2).
        let small_gp = post_rpc(addr, r#"{"jsonrpc":"2.0","id":32,"method":"eth_gasPrice","params":[]}"#);
        let big_gp = post_rpc(addr, r#"{"jsonrpc":"2.0","id":33,"method":"eth_bigBlockGasPrice","params":[]}"#);
        assert_eq!(
            parse_u64_hex(small_gp["result"].as_str().unwrap()),
            gas_price_quote(Some(b3.parent_gas())).unwrap()
        );
        assert_eq!(
            parse_u64_hex(big_gp["result"].as_str().unwrap()),
            gas_price_quote(Some(b2.parent_gas())).unwrap()
        );

        // 9. eth_call using executed tip hash + BLOCKHASH opcode reading executed block 1 hash!
        let call_bh = post_rpc(
            addr,
            &format!(
                r#"{{"jsonrpc":"2.0","id":34,"method":"eth_call","params":[{{"to":"{}","data":"0x0000000000000000000000000000000000000000000000000000000000000001"}},"{}"]}}"#,
                format_hex_20(&bh_reader),
                format_hex_32(&b3.hash),
            ),
        );
        assert_eq!(call_bh["result"], format_hex_32(&b1.hash));

        // 10. Read-only invariant: state root & EvmStateAdapter are bit-identical after all RPC calls!
        {
            let guard = shared.read().unwrap();
            assert_eq!(guard.abci_state_root(), root_before);
            assert_eq!(guard.evm_state(), &state_before);
        }

        let snapshot = vec![
            bob_bal,
            alice_nonce,
            rpc_b1_hashes,
            rpc_b1_by_hash_full,
            rpc_b2_full,
            b2_receipts_by_num,
            all_logs,
            fh,
            small_gp,
            big_gp,
            call_bh,
        ];
        server.stop();
        (
            root_before,
            b1.hash,
            b2.hash,
            b3.hash,
            b2.transactions[1].hash,
            b2.transactions[2].hash,
            snapshot,
        )
    };

    // ---- Restart from checkpoint on disk and verify 100% persistence & exact RPC parity ----
    {
        let eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).expect("restore");
        assert_eq!(eng.abci_state_root(), root_before_restart);
        assert_eq!(eng.evm_blocks().len(), 3);
        assert_eq!(eng.evm_block_at(1).unwrap().hash, b1_hash);
        assert_eq!(eng.evm_block_at(2).unwrap().hash, b2_hash);
        assert_eq!(eng.evm_block_at(3).unwrap().hash, b3_hash);
        assert!(eng.evm_tx_by_hash(&b2_rev_hash).is_some());
        assert!(eng.evm_tx_by_hash(&b2_charlie_hash).is_some());

        let (_, server) = start_server(eng);
        let addr = server.local_addr();

        let after_replies = vec![
            post_rpc(addr, &format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["{}","latest"]}}"#, format_hex_20(&bob))),
            post_rpc(addr, &format!(r#"{{"jsonrpc":"2.0","id":4,"method":"eth_getTransactionCount","params":["{}","latest"]}}"#, format_hex_20(&alice))),
            post_rpc(addr, r#"{"jsonrpc":"2.0","id":10,"method":"eth_getBlockByNumber","params":["0x1",false]}"#),
            post_rpc(addr, &format!(r#"{{"jsonrpc":"2.0","id":11,"method":"eth_getBlockByHash","params":["{}",true]}}"#, format_hex_32(&b1_hash))),
            post_rpc(addr, r#"{"jsonrpc":"2.0","id":35,"method":"eth_getBlockByNumber","params":["0x2",true]}"#),
            post_rpc(addr, r#"{"jsonrpc":"2.0","id":23,"method":"eth_getBlockReceipts","params":["0x2"]}"#),
            post_rpc(addr, r#"{"jsonrpc":"2.0","id":30,"method":"eth_getLogs","params":[{"fromBlock":"0x1","toBlock":"0x3"}]}"#),
            post_rpc(addr, r#"{"jsonrpc":"2.0","id":31,"method":"eth_feeHistory","params":[3,"latest",[0,50,100]]}"#),
            post_rpc(addr, r#"{"jsonrpc":"2.0","id":32,"method":"eth_gasPrice","params":[]}"#),
            post_rpc(addr, r#"{"jsonrpc":"2.0","id":33,"method":"eth_bigBlockGasPrice","params":[]}"#),
            post_rpc(
                addr,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":34,"method":"eth_call","params":[{{"to":"{}","data":"0x0000000000000000000000000000000000000000000000000000000000000001"}},"{}"]}}"#,
                    format_hex_20(&bh_reader),
                    format_hex_32(&b3_hash),
                ),
            ),
        ];
        assert_eq!(after_replies, before_replies);
        server.stop();
    }

    // Tamper negative controls: flipping a byte in `evm_blocks.bin` or removing it fails restore closed.
    let evm_blocks_path = dir.0.join("checkpoint").join("3").join("evm_blocks.bin");
    let saved = fs::read(&evm_blocks_path).unwrap();
    assert!(!saved.is_empty());
    let mut tampered = saved.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    fs::write(&evm_blocks_path, &tampered).unwrap();
    assert!(NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).is_err());

    fs::remove_file(&evm_blocks_path).unwrap();
    assert!(NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).is_err());

    fs::write(&evm_blocks_path, &saved).unwrap();
    assert!(NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).is_ok());
}

#[test]
fn eth_get_logs_filtering_limits_and_oversized_response_budget() {
    let dir = TempDir::new("logs-filter-budget");
    let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();

    let alice = [0xa1u8; 20];
    let emitter_a = [0xe1u8; 20];
    let emitter_b = [0xe2u8; 20];
    let big_emitter = [0xe3u8; 20];

    let code_a = log0_to_log4_sstore_runtime();
    // Contract B emits LOG2(TOPIC_ALT, TOPIC_1, data=0x1122).
    let mut code_b = vec![0x61, 0x11, 0x22, 0x60, 0x00, 0x52];
    code_b.push(0x7f);
    code_b.extend_from_slice(&TOPIC_1);
    code_b.push(0x7f);
    code_b.extend_from_slice(&TOPIC_ALT);
    code_b.extend_from_slice(&[0x60, 0x02, 0x60, 0x1e, 0xa2, 0x00]);
    // Big log emitter: LOG0(offset=0, size=0x8000 = 32768 bytes) -> cost 65,792 per log.
    let code_big = vec![0x61, 0x80, 0x00, 0x60, 0x00, 0xa0, 0x00];

    {
        let mut st = eng.evm_state_mut();
        st.set_account(
            alice,
            EvmAccountRecord { nonce: 0, balance: 10u128.pow(21), code_hash: [0; 32] },
        );
        st.set_contract(emitter_a, keccak256(&code_a), code_a);
        st.set_contract(emitter_b, keccak256(&code_b), code_b);
        st.set_contract(big_emitter, keccak256(&code_big), code_big);
    }

    let mut sink: Vec<L1Effect> = Vec::new();
    // Execute block 1 (small): emitter_a emits 5 logs (LOG0..LOG4).
    let tx0 = Transaction::legacy(alice, TxKind::Call(emitter_a), 0, U256::ZERO, vec![], 500_000, U256::from_u64(100_000_000));
    eng.build_small_evm_block_and_apply_l1_effects(
        1_700_000_000,
        100_000_000,
        HyperEvmSpecId::Prague,
        ExecutorConfig::default(),
        &[tx0],
        None,
        &|_, _| false,
        &mut sink,
    )
    .unwrap();

    // Execute block 2 (small): emitter_b emits 1 log (LOG2(TOPIC_ALT, TOPIC_1)).
    advance_height(&mut eng, 1);
    let tx1 = Transaction::legacy(alice, TxKind::Call(emitter_b), 1, U256::ZERO, vec![], 200_000, U256::from_u64(100_000_000));
    eng.build_small_evm_block_and_apply_l1_effects(
        1_700_000_001,
        100_000_000,
        HyperEvmSpecId::Prague,
        ExecutorConfig::default(),
        &[tx1],
        None,
        &|_, _| false,
        &mut sink,
    )
    .unwrap();

    // Execute block 3 (big): 17 x 32 KiB LOG0 events -> 17 * 65,792 = 1,118,464 > 1,048,576 budget!
    advance_height(&mut eng, 2);
    let big_txs: Vec<Transaction> = (0u64..17)
        .map(|i| {
            Transaction::legacy(
                alice,
                TxKind::Call(big_emitter),
                2 + i,
                U256::ZERO,
                vec![],
                500_000,
                U256::from_u64(100_000_000),
            )
        })
        .collect();
    let out_big = eng
        .build_big_evm_block_and_apply_l1_effects(
            1_700_000_002,
            100_000_000,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &big_txs,
            None,
            &|_, _| false,
            &mut sink,
        )
        .unwrap();
    assert_eq!(out_big.receipts.len(), 17);

    let b1_hash = eng.evm_block_at(1).unwrap().hash;
    let b2_hash = eng.evm_block_at(2).unwrap().hash;
    let (_, server) = start_server(eng);
    let addr = server.local_addr();

    // Address filtering: emitter_b alone -> 1 log.
    let by_addr = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{{"fromBlock":"0x1","toBlock":"0x2","address":"{}"}}]}}"#,
            format_hex_20(&emitter_b)
        ),
    );
    assert_eq!(by_addr["result"].as_array().unwrap().len(), 1);
    assert_eq!(by_addr["result"][0]["data"], "0x1122");

    // Positional topics with wildcard + OR-list: `[ [TOPIC_0, TOPIC_ALT], TOPIC_1 ]` across 1..=2:
    // Matches LOG2, LOG3, LOG4 in block 1 (3 logs) + LOG2 in block 2 (1 log) = 4 logs!
    let by_topics = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getLogs","params":[{{"fromBlock":"0x1","toBlock":"0x2","topics":[["{}","{}"],"{}"]}}]}}"#,
            format_hex_32(&TOPIC_0),
            format_hex_32(&TOPIC_ALT),
            format_hex_32(&TOPIC_1),
        ),
    );
    assert_eq!(by_topics["result"].as_array().unwrap().len(), 4);

    // 4th topic slot filter `[null, null, null, TOPIC_3]` matches ONLY LOG4 in block 1!
    let only_log4 = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"eth_getLogs","params":[{{"fromBlock":"0x1","toBlock":"0x2","topics":[null,null,null,"{}"]}}]}}"#,
            format_hex_32(&TOPIC_3),
        ),
    );
    let log4_arr = only_log4["result"].as_array().unwrap();
    assert_eq!(log4_arr.len(), 1);
    assert_eq!(log4_arr[0]["topics"].as_array().unwrap().len(), 4);
    assert_eq!(log4_arr[0]["logIndex"], "0x4");

    // blockHash filter (named `{"filter": ...}` param form too!).
    let by_bhash = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"eth_getLogs","params":{{"filter":{{"blockHash":"{}"}}}}}}"#,
            format_hex_32(&b2_hash)
        ),
    );
    assert_eq!(by_bhash["result"].as_array().unwrap().len(), 1);
    assert_eq!(by_bhash["result"][0]["blockNumber"], "0x2");

    // Block 0 is read before `toBlock: "earliest"` is looked at, and this node does not store it.
    let to_earliest = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":5,"method":"eth_getLogs","params":[{"fromBlock":"earliest","toBlock":"earliest"}]}"#,
    );
    assert_eq!(to_earliest["error"]["message"], "invalid block range");

    // Block 1 via blockHash DOES return its 5 logs.
    let b1_by_hash = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":6,"method":"eth_getLogs","params":[{{"blockHash":"{}"}}]}}"#,
            format_hex_32(&b1_hash)
        ),
    );
    assert_eq!(b1_by_hash["result"].as_array().unwrap().len(), 5);

    // Unknown blockHash -> -32001 `block not found: hash 0x...`.
    let unknown_bh = format_hex_32(&[0xfe; 32]);
    let unk_resp = post_rpc(
        addr,
        &format!(r#"{{"jsonrpc":"2.0","id":7,"method":"eth_getLogs","params":[{{"blockHash":"{unknown_bh}"}}]}}"#),
    );
    assert_eq!(unk_resp["error"]["code"], -32001);
    assert_eq!(unk_resp["error"]["message"], format!("block not found: hash {unknown_bh}"));

    // blockHash + fromBlock -> -32602.
    let conflict = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":8,"method":"eth_getLogs","params":[{{"blockHash":"{}","fromBlock":"0x0"}}]}}"#,
            format_hex_32(&b1_hash)
        ),
    );
    assert_eq!(conflict["error"]["code"], -32602);

    // Missing block in scan range (block 4 does not exist) -> -32602 `invalid block range`.
    let missing_blk = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":9,"method":"eth_getLogs","params":[{"fromBlock":"0x2","toBlock":"0x4"}]}"#,
    );
    assert_eq!(missing_blk["error"]["code"], -32602);
    assert_eq!(missing_blk["error"]["message"], "invalid block range");

    // Block 3's 17 x 32 KiB LOG0 events overflow the 1 MiB response budget -> -32008 + exact data!
    let oversized = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":10,"method":"eth_getLogs","params":[{"fromBlock":"0x3","toBlock":"0x3"}]}"#,
    );
    assert_eq!(oversized["error"]["code"], -32008);
    assert_eq!(oversized["error"]["message"], "Response is too big");
    assert_eq!(oversized["error"]["data"], "Exceeded max limit of 1048576");

    server.stop();
}

#[test]
fn negative_controls_ignored_block_argument_missing_heights_and_strict_param_validation() {
    let dir = TempDir::new("negative-controls");
    let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();

    // L1 heights 1 and 2 with one EVM block at height 2: it is EVM block 1, and 0 and 2 are missing.
    advance_height(&mut eng, 1);
    advance_height(&mut eng, 2);
    let mut sink: Vec<L1Effect> = Vec::new();
    eng.build_small_evm_block_and_apply_l1_effects(
        1_700_000_200,
        100_000_000,
        HyperEvmSpecId::Prague,
        ExecutorConfig::default(),
        &[],
        None,
        &|_, _| false,
        &mut sink,
    )
    .unwrap();

    let local_digest_h1 = eng.block_digest_at_height(1).unwrap();
    let (_, server) = start_server(eng);
    let addr = server.local_addr();
    let addr_hex = format_hex_20(&[0x11; 20]);
    let unknown_hash = format_hex_32(&[0xab; 32]);

    // 1. #115 decodes and then ignores the block argument of the account reads
    // (RE-012-i11361-simulation-context): each reply is the one for the current state.
    for (method, params) in [
        ("eth_getBalance", format!(r#"["{addr_hex}","0x1"]"#)),
        ("eth_getBalance", format!(r#"["{addr_hex}","earliest"]"#)),
        ("eth_getBalance", format!(r#"["{addr_hex}","{}"]"#, format_hex_32(&local_digest_h1))),
        ("eth_getTransactionCount", format!(r#"["{addr_hex}","0x1"]"#)),
        ("eth_getCode", format!(r#"["{addr_hex}","0x1"]"#)),
        ("eth_getStorageAt", format!(r#"["{addr_hex}","0x0","0x1"]"#)),
    ] {
        let resp = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#),
        );
        let current = params.rsplit_once(',').unwrap().0;
        let want = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{current}]}}"#),
        );
        assert!(want["result"].is_string(), "{method} {current}] -> {want}");
        assert_eq!(resp, want, "{method} {params}");
    }

    // 2. Missing blocks (0, 2, 99) on executed-block-only by-number methods MUST fail closed (-32603).
    for (method, rest) in [
        ("eth_getBlockByNumber", ",false"),
        ("eth_getBlockByNumber", ",true"),
        ("eth_getBlockTransactionCountByNumber", ""),
        ("eth_getTransactionByBlockNumberAndIndex", r#","0x0""#),
        ("eth_getBlockReceipts", ""),
    ] {
        for (tag, expected_h) in [("earliest", 0u64), ("0x2", 2), ("0x63", 99)] {
            let resp = post_rpc(
                addr,
                &format!(r#"{{"jsonrpc":"2.0","id":2,"method":"{method}","params":["{tag}"{rest}]}}"#),
            );
            assert_eq!(resp["error"]["code"], -32603, "{method} {tag} -> {resp}");
            assert_eq!(
                resp["error"]["message"],
                format!("invalid block height: {expected_h}"),
                "{method} {tag} -> {resp}"
            );
        }
        // `pending` MUST return `result: null` without a read (#115).
        let pending = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":3,"method":"{method}","params":["pending"{rest}]}}"#),
        );
        assert_eq!(pending["result"], Value::Null, "{method} pending -> {pending}");
    }

    // 3. Unknown hashes AND local ABCI digest (not an executed EVM block!) MUST return `result: null`.
    for (method, params) in [
        ("eth_getBlockByHash", format!(r#"["{unknown_hash}",false]"#)),
        ("eth_getBlockByHash", format!(r#"["{}",false]"#, format_hex_32(&local_digest_h1))),
        ("eth_getBlockTransactionCountByHash", format!(r#"["{unknown_hash}"]"#)),
        ("eth_getTransactionByHash", format!(r#"["{unknown_hash}"]"#)),
        ("eth_getTransactionByBlockHashAndIndex", format!(r#"["{unknown_hash}","0x0"]"#)),
        ("eth_getTransactionReceipt", format!(r#"["{unknown_hash}"]"#)),
        ("eth_getBlockReceipts", format!(r#"["{unknown_hash}"]"#)),
    ] {
        let resp = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":4,"method":"{method}","params":{params}}}"#),
        );
        assert_eq!(resp["result"], Value::Null, "{method} {params} -> {resp}");
    }

    // 4. eth_feeHistory: block 1 alone succeeds; two blocks (0..=1) are refused with
    // #115 `0x2a205d0` `-32602 "invalid block range"` because block 0 is not stored.
    let fh_ok = post_rpc(addr, r#"{"jsonrpc":"2.0","id":5,"method":"eth_feeHistory","params":[1,"latest",[]]}"#);
    assert_eq!(fh_ok["result"]["oldestBlock"], "0x1");
    let fh_missing = post_rpc(addr, r#"{"jsonrpc":"2.0","id":6,"method":"eth_feeHistory","params":[2,"latest",[]]}"#);
    assert_eq!(fh_missing["error"]["code"], -32602);
    assert_eq!(fh_missing["error"]["message"], "invalid block range");

    // 5. Strict #115 parameter validation (-32602).
    for (method, params) in [
        ("eth_getBalance", "[]"),
        ("eth_getBalance", r#"["0x1234"]"#),
        ("eth_getBalance", r#"{"address":"0x1111111111111111111111111111111111111111","address":"0x1111111111111111111111111111111111111111"}"#),
        ("eth_getBlockByNumber", "[]"),
        ("eth_getBlockByNumber", r#"["0x2","true"]"#),
        ("eth_getBlockByNumber", r#"["0x2",1]"#),
        ("eth_getBlockByNumber", r#"["0x2",null]"#),
        ("eth_getBlockByHash", &format!(r#"["{unknown_hash}","false"]"#)),
        ("eth_getBlockByHash", &format!(r#"["{unknown_hash}",null]"#)),
        ("eth_getBlockTransactionCountByNumber", "[]"),
        ("eth_getBlockTransactionCountByHash", r#"["0x1234"]"#),
        ("eth_getTransactionByHash", "[]"),
        ("eth_getTransactionReceipt", r#"["0xnothex"]"#),
        ("eth_getBlockReceipts", "[]"),
        // Bad index MUST fail with -32602 BEFORE reading missing block 0x99 (#115 0x2d07e10).
        ("eth_getTransactionByBlockNumberAndIndex", r#"["0x99","0xzz"]"#),
        ("eth_getTransactionByBlockNumberAndIndex", r#"["0x2"]"#),
        ("eth_getTransactionByBlockHashAndIndex", &format!(r#"["{unknown_hash}","not-an-index"]"#)),
        // EIP-1898 mixed-null block-id objects MUST be rejected (-32602).
        ("eth_getBalance", r#"["0x1111111111111111111111111111111111111111",{"blockNumber":"0x2","blockHash":null}]"#),
        ("eth_getBalance", &format!(r#"["0x1111111111111111111111111111111111111111",{{"blockHash":"{unknown_hash}","blockNumber":null}}]"#)),
        ("eth_getBlockReceipts", r#"[{"blockNumber":"0x2","blockHash":null}]"#),
        // Duplicate named `filter` key MUST be rejected (-32602).
        ("eth_getLogs", r#"{"filter":{},"filter":{}}"#),
    ] {
        let resp = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{params}}}"#),
        );
        assert_eq!(resp["error"]["code"], -32602, "{method} {params} -> {resp}");
    }

    // 6. System-tx methods match #115 (`0x2a288e0` -> `0x2a0b970` -> `0x2a0bf50`, `0x2a28c80`):
    // existing block -> `[]`, missing height -> `-32603`, `pending` / unknown hash -> `null`,
    // named `eth_usingBigBlocks` accepts `{"address": ...}` and rejects duplicates.
    let sys_ok = post_rpc(addr, r#"{"jsonrpc":"2.0","id":8,"method":"eth_getSystemTxsByBlockNumber","params":["0x1"]}"#);
    assert_eq!(sys_ok["result"], serde_json::json!([]));
    let sys_missing = post_rpc(addr, r#"{"jsonrpc":"2.0","id":9,"method":"eth_getSystemTxsByBlockNumber","params":["0x2"]}"#);
    assert_eq!(sys_missing["error"]["code"], -32603);
    assert_eq!(sys_missing["error"]["message"], "invalid block height: 2");
    let sys_pending = post_rpc(addr, r#"{"jsonrpc":"2.0","id":10,"method":"eth_getSystemTxsByBlockNumber","params":["pending"]}"#);
    assert_eq!(sys_pending["result"], Value::Null);
    let sys_unk_hash = post_rpc(
        addr,
        &format!(r#"{{"jsonrpc":"2.0","id":11,"method":"eth_getSystemTxsByBlockHash","params":["{unknown_hash}"]}}"#),
    );
    assert_eq!(sys_unk_hash["result"], Value::Null);
    let big_named = post_rpc(
        addr,
        &format!(r#"{{"jsonrpc":"2.0","id":12,"method":"eth_usingBigBlocks","params":{{"address":"{addr_hex}","ignored":1}}}}"#),
    );
    assert_eq!(big_named["result"], Value::Bool(false));
    let big_dup = post_rpc(
        addr,
        &format!(r#"{{"jsonrpc":"2.0","id":13,"method":"eth_usingBigBlocks","params":{{"address":"{addr_hex}","address":"{addr_hex}"}}}}"#),
    );
    assert_eq!(big_dup["error"]["code"], -32602);

    server.stop();

    // 7. The archive has no row even at the head. Both ranges are incomplete.
    let empty_dir = TempDir::new("empty-logs-bounds");
    let empty_engine = Arc::new(RwLock::new(
        NodeEngine::open_or_restore(ChainName::Local, &empty_dir.0).unwrap(),
    ));
    let empty_server = LocalHttpServer::start(
        Arc::clone(&empty_engine),
        HttpServerConfig {
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            serve_info: false,
            serve_evm_rpc: true,
        },
    )
    .unwrap();
    let empty_addr = empty_server.local_addr();
    let missing_tip = post_rpc(
        empty_addr,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{}]}"#,
    );
    assert_eq!(missing_tip["error"]["code"], -32602);
    assert_eq!(missing_tip["error"]["message"], "invalid block range");
    let past_tip = post_rpc(
        empty_addr,
        r#"{"jsonrpc":"2.0","id":2,"method":"eth_getLogs","params":[{"fromBlock":"0x0","toBlock":"0x99"}]}"#,
    );
    assert_eq!(past_tip["error"]["code"], -32602);
    assert_eq!(past_tip["error"]["message"], "invalid block range");
    empty_server.stop();
}
