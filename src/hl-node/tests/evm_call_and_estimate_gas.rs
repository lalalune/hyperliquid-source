//! End-to-end tests for `eth_call` and `eth_estimateGas` running through `src/evm`
//! against `NodeEngine` state over the `/evm` HTTP JSON-RPC endpoint.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20, format_hex_32};
use hl_node::evm::system::{BIG_BLOCK_GAS_LIMIT, WHYPE_SYSTEM_ADDRESS};
use hl_node::evm::{
    EvmAccountRecord, ExecutorConfig, ExitKind, HyperEvmSpecId, L1Effect, Transaction, TxKind,
    U256,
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
            "hl-node-evm-call-{label}-{}-{nanos}",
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
        panic!("response must be valid JSON ({e}): {}", resp.body);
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

fn parse_u64_hex(text: &str) -> u64 {
    let hex = text.strip_prefix("0x").expect("0x prefix");
    u64::from_str_radix(hex, 16).expect("hex u64")
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn abi_error_string(reason: &str) -> Vec<u8> {
    let mut out = vec![0x08, 0xc3, 0x79, 0xa0];
    out.extend_from_slice(&U256::from_u64(32).to_be_bytes());
    out.extend_from_slice(&U256::from_u64(reason.len() as u64).to_be_bytes());
    out.extend_from_slice(reason.as_bytes());
    while out.len() % 32 != 4 {
        out.push(0);
    }
    out
}

/// Bytecode that reverts with the exact `payload` bytes.
fn revert_bytecode(payload: &[u8]) -> Vec<u8> {
    let mut code = Vec::new();
    for (i, chunk) in payload.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        word[..chunk.len()].copy_from_slice(chunk);
        code.push(0x7f); // PUSH32
        code.extend_from_slice(&word);
        code.push(0x60); // PUSH1 offset
        code.push((i * 32) as u8);
        code.push(0x52); // MSTORE
    }
    code.push(0x60);
    code.push(payload.len() as u8);
    code.push(0x60);
    code.push(0x00);
    code.push(0xfd); // REVERT
    code
}

#[test]
fn eth_call_executes_bytecode_storage_kv_overlay_and_is_strictly_read_only() {
    let dir = TempDir::new("basic");
    let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();

    // Contract A in `evm_state`: loads slot 0, adds calldataload(0), writes sum to slot 1,
    // and returns the 32-byte sum.
    let contract_a = [0x11u8; 20];
    let slot0 = [0u8; 32];
    let mut slot1 = [0u8; 32];
    slot1[31] = 1;
    let code_a = vec![
        0x60, 0x00, 0x54, // PUSH1 0; SLOAD
        0x60, 0x00, 0x35, // PUSH1 0; CALLDATALOAD
        0x01, // ADD
        0x80, // DUP1
        0x60, 0x01, 0x55, // PUSH1 1; SSTORE (must not persist!)
        0x60, 0x00, 0x52, // PUSH1 0; MSTORE
        0x60, 0x20, 0x60, 0x00, 0xf3, // PUSH1 32; PUSH1 0; RETURN
    ];
    let mut val0 = [0u8; 32];
    val0[31] = 100;
    eng.evm_state_mut()
        .set_contract(contract_a, hl_node::evm::keccak256(&code_a), code_a);
    eng.evm_state_mut().sstore(contract_a, slot0, val0);

    // Contract B installed through the `evm_kvs` overlay (`set_evm_code` / `set_evm_storage_slot`):
    // returns SLOAD(0).
    let contract_b = [0x22u8; 20];
    let code_b = vec![
        0x60, 0x00, 0x54, // PUSH1 0; SLOAD
        0x60, 0x00, 0x52, // PUSH1 0; MSTORE
        0x60, 0x20, 0x60, 0x00, 0xf3, // RETURN 32 bytes
    ];
    let mut val_b = [0u8; 32];
    val_b[30] = 0xbe;
    val_b[31] = 0xef;
    eng.set_evm_code(contract_b, code_b).unwrap();
    eng.set_evm_storage_slot(contract_b, slot0, val_b).unwrap();

    let root_before = eng.abci_state_root();
    let (shared, server) = start_server(eng);
    let addr = server.local_addr();

    // Call Contract A with calldata = 42 -> 100 + 42 = 142 (0x8e).
    let arg42 = hex_bytes(&U256::from_u64(42).to_be_bytes());
    let expected142 = hex_bytes(&U256::from_u64(142).to_be_bytes());
    let reply = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{{"to":"{}","data":"{arg42}"}},"latest"]}}"#,
            format_hex_20(&contract_a),
        ),
    );
    assert_eq!(reply["result"], expected142, "reply={reply}");

    // `input` alias works identically; matching `data` + `input` succeeds; mismatched fails -32602.
    let reply_input = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_call","params":[{{"to":"{}","input":"{arg42}"}}]}}"#,
            format_hex_20(&contract_a),
        ),
    );
    assert_eq!(reply_input["result"], expected142, "reply={reply_input}");

    let reply_both_same = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"eth_call","params":[{{"to":"{}","data":"{arg42}","input":"{arg42}"}}]}}"#,
            format_hex_20(&contract_a),
        ),
    );
    assert_eq!(reply_both_same["result"], expected142, "reply={reply_both_same}");

    let reply_both_conflict = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"eth_call","params":[{{"to":"{}","data":"0x01","input":"0x02"}}]}}"#,
            format_hex_20(&contract_a),
        ),
    );
    assert_eq!(reply_both_conflict["error"]["code"], -32602, "reply={reply_both_conflict}");

    // Contract B via `evm_kvs` overlay returns 0x00..beef.
    let reply_b = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"eth_call","params":[{{"to":"{}"}}]}}"#,
            format_hex_20(&contract_b),
        ),
    );
    assert_eq!(reply_b["result"], hex_bytes(&val_b), "reply={reply_b}");

    // Strict read-only invariant: SSTORE to slot 1 inside eth_call must NOT persist.
    let eng_guard = shared.read().unwrap();
    assert_eq!(eng_guard.abci_state_root(), root_before);
    assert_eq!(eng_guard.evm_storage_slot(contract_a, slot1), None);
    drop(eng_guard);
    server.stop();
}

#[test]
fn eth_call_env_opcodes_precompiles_deploy_and_whype_state() {
    let dir = TempDir::new("env-whype");
    let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    eng.install_evm_system_contracts();

    let alice = [0xa1u8; 20];
    eng.evm_state_mut().set_account(
        alice,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0u8; 32] },
    );

    // Apply a block so height == 1.
    eng.apply_block(NodeBlock {
        height: 1,
        round: 1,
        proposer_id: 1,
        tx_payload: Vec::new(),
        evm_kvs_writes: Vec::new(),
    })
    .unwrap();

    // Execute a real HyperEVM deposit into WHype (`0x55..55`) for 42_000 wei.
    let tx_deposit = Transaction::legacy(
        alice,
        TxKind::Call(WHYPE_SYSTEM_ADDRESS),
        0,
        U256::from_u64(42_000),
        vec![0xd0, 0xe3, 0x0d, 0xb0],
        200_000,
        U256::from_u64(1_000_000_000),
    );
    let mut sink: Vec<L1Effect> = Vec::new();
    let blk = eng
        .build_small_evm_block_and_apply_l1_effects(
            1_700_000_000,
            0,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[tx_deposit],
            None,
            &|_, _| false,
            &mut sink,
        )
        .unwrap();
    assert_eq!(blk.receipts[0].1.exit, ExitKind::Success);

    // Contract returning 4 words: [CHAINID, NUMBER, CALLVALUE, CALLER].
    let env_contract = [0x33u8; 20];
    let env_code = vec![
        0x46, 0x60, 0x00, 0x52, // CHAINID -> mem[0]
        0x43, 0x60, 0x20, 0x52, // NUMBER -> mem[32]
        0x34, 0x60, 0x40, 0x52, // CALLVALUE -> mem[64]
        0x33, 0x60, 0x60, 0x52, // CALLER -> mem[96]
        0x60, 0x80, 0x60, 0x00, 0xf3, // RETURN 128 bytes
    ];
    eng.evm_state_mut().set_contract(
        env_contract,
        hl_node::evm::keccak256(&env_code),
        env_code,
    );

    let root_before = eng.abci_state_root();
    let (shared, server) = start_server(eng);
    let addr = server.local_addr();

    // 1. WHype.balanceOf(alice) (`0x70a08231`) returns 42_000 (0xa410).
    let mut balance_of_call = vec![0x70, 0xa0, 0x82, 0x31];
    balance_of_call.extend_from_slice(&[0u8; 12]);
    balance_of_call.extend_from_slice(&alice);
    let whype_reply = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{{"to":"{}","data":"{}"}}]}}"#,
            format_hex_20(&WHYPE_SYSTEM_ADDRESS),
            hex_bytes(&balance_of_call),
        ),
    );
    assert_eq!(
        whype_reply["result"],
        hex_bytes(&U256::from_u64(42_000).to_be_bytes()),
        "whype_reply={whype_reply}"
    );

    // 2. Environment opcodes: CHAINID=998 (Testnet), NUMBER=2 (next block), CALLVALUE=777, CALLER=alice.
    let env_reply = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_call","params":[{{"from":"{}","to":"{}","value":"0x309"}}]}}"#,
            format_hex_20(&alice),
            format_hex_20(&env_contract),
        ),
    );
    let mut expected_env = Vec::with_capacity(128);
    expected_env.extend_from_slice(&U256::from_u64(998).to_be_bytes());
    expected_env.extend_from_slice(&U256::from_u64(2).to_be_bytes());
    expected_env.extend_from_slice(&U256::from_u64(0x309).to_be_bytes());
    expected_env.extend_from_slice(&[0u8; 12]);
    expected_env.extend_from_slice(&alice);
    assert_eq!(env_reply["result"], hex_bytes(&expected_env), "env_reply={env_reply}");

    // 3. Standard precompile 0x04 (Identity) and 0x02 (SHA-256).
    let id_reply = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":3,"method":"eth_call","params":[{"to":"0x0000000000000000000000000000000000000004","data":"0xdeadbeef"}]}"#,
    );
    assert_eq!(id_reply["result"], "0xdeadbeef", "id_reply={id_reply}");

    let sha_reply = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":4,"method":"eth_call","params":[{"to":"0x0000000000000000000000000000000000000002","data":"0x"}]}"#,
    );
    assert_eq!(
        sha_reply["result"],
        "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "sha_reply={sha_reply}"
    );

    // 4. HyperEVM read precompile 0x0809 (L1BlockNumber) returns height 1.
    let l1_blk_reply = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":5,"method":"eth_call","params":[{"to":"0x0000000000000000000000000000000000000809"}]}"#,
    );
    assert_eq!(
        l1_blk_reply["result"],
        hex_bytes(&U256::from_u64(1).to_be_bytes()),
        "l1_blk_reply={l1_blk_reply}"
    );

    // 5. Contract creation simulation (`to: null`): initcode returns runtime bytes `0x602a`.
    let initcode = vec![
        0x61, 0x60, 0x2a, // PUSH2 0x602a
        0x60, 0x00, 0x52, // MSTORE at 0 (bytes 30..32)
        0x60, 0x02, 0x60, 0x1e, 0xf3, // RETURN 2 bytes at offset 30
    ];
    let deploy_reply = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":6,"method":"eth_call","params":[{{"data":"{}"}}]}}"#,
            hex_bytes(&initcode),
        ),
    );
    assert_eq!(deploy_reply["result"], "0x602a", "deploy_reply={deploy_reply}");

    // 6. Negative control: unimplemented precompile 0x0a (KZG) fails explicitly instead of returning 0x.
    let unimpl_reply = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_call","params":[{"to":"0x000000000000000000000000000000000000000a","data":"0x"}]}"#,
    );
    assert_eq!(unimpl_reply["error"]["code"], -32003, "unimpl_reply={unimpl_reply}");

    assert_eq!(shared.read().unwrap().abci_state_root(), root_before);
    server.stop();
}

#[test]
fn eth_call_reports_reverts_halts_and_enforces_30m_gas_cap() {
    let dir = TempDir::new("reverts-gas-cap");
    let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();

    // Contract 1: empty REVERT.
    let c_empty_rev = [0x41u8; 20];
    let code_empty_rev = vec![0x60, 0x00, 0x60, 0x00, 0xfd];
    eng.evm_state_mut().set_contract(
        c_empty_rev,
        hl_node::evm::keccak256(&code_empty_rev),
        code_empty_rev,
    );

    // Contract 2: ABI Error(string) with quotes to verify JSON escaping.
    let c_str_rev = [0x42u8; 20];
    let reason = "bad \"quote\"\\path";
    let abi_rev = abi_error_string(reason);
    let code_str_rev = revert_bytecode(&abi_rev);
    eng.evm_state_mut().set_contract(
        c_str_rev,
        hl_node::evm::keccak256(&code_str_rev),
        code_str_rev,
    );

    // Contract 3: custom 4-byte error 0xdeadbeef.
    let c_custom_rev = [0x43u8; 20];
    let code_custom_rev = revert_bytecode(&[0xde, 0xad, 0xbe, 0xef]);
    eng.evm_state_mut().set_contract(
        c_custom_rev,
        hl_node::evm::keccak256(&code_custom_rev),
        code_custom_rev,
    );

    // Contract 4: INVALID opcode (0xfe).
    let c_invalid = [0x44u8; 20];
    eng.evm_state_mut()
        .set_contract(c_invalid, hl_node::evm::keccak256(&[0xfe]), vec![0xfe]);

    // Contract 5: returns GAS opcode as 32-byte word to observe exact #115 gas cap (30,000,000).
    let c_gas = [0x45u8; 20];
    let code_gas = vec![
        0x5a, // GAS
        0x60, 0x00, 0x52, // MSTORE
        0x60, 0x20, 0x60, 0x00, 0xf3, // RETURN
    ];
    eng.evm_state_mut()
        .set_contract(c_gas, hl_node::evm::keccak256(&code_gas), code_gas);

    // Funded caller for balance-derived gas allowance test (#115 0x2a2fd10).
    let funded = [0x46u8; 20];
    eng.evm_state_mut().set_account(
        funded,
        EvmAccountRecord { nonce: 0, balance: 50_000_000, code_hash: [0u8; 32] },
    );

    let (_shared, server) = start_server(eng);
    let addr = server.local_addr();

    // Empty revert -> code 3, message "execution reverted", no data field.
    let r1 = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{{"to":"{}"}}]}}"#,
            format_hex_20(&c_empty_rev),
        ),
    );
    assert_eq!(r1["error"]["code"], 3, "r1={r1}");
    assert_eq!(r1["error"]["message"], "execution reverted", "r1={r1}");
    assert!(r1["error"].get("data").is_none(), "r1={r1}");

    // ABI Error(string) with quotes -> valid JSON, decoded reason, exact hex data.
    let r2 = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_call","params":[{{"to":"{}"}}]}}"#,
            format_hex_20(&c_str_rev),
        ),
    );
    assert_eq!(r2["error"]["code"], 3, "r2={r2}");
    assert_eq!(r2["error"]["message"], format!("execution reverted: {reason}"), "r2={r2}");
    assert_eq!(r2["error"]["data"], hex_bytes(&abi_rev), "r2={r2}");

    // Custom 4-byte error -> code 3, "execution reverted", exact hex data.
    let r3 = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"eth_call","params":[{{"to":"{}"}}]}}"#,
            format_hex_20(&c_custom_rev),
        ),
    );
    assert_eq!(r3["error"]["code"], 3, "r3={r3}");
    assert_eq!(r3["error"]["message"], "execution reverted", "r3={r3}");
    assert_eq!(r3["error"]["data"], "0xdeadbeef", "r3={r3}");

    // INVALID opcode: code and text of RE-012-i11361-simulation-errors.
    let r4 = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"eth_call","params":[{{"to":"{}"}}]}}"#,
            format_hex_20(&c_invalid),
        ),
    );
    assert_eq!(r4["error"]["code"], -32003, "r4={r4}");
    assert_eq!(r4["error"]["message"], "EVM error: InvalidFEOpcode", "r4={r4}");

    // #115 gas cap: omitted, null, and >30M all normalize to 30,000,000 (`0x2a09b53`).
    let gas_from_result = |reply: &Value| -> u64 {
        let hex = reply["result"].as_str().expect("result string");
        parse_u64_hex(&format!("0x{}", &hex[hex.len() - 16..]))
    };
    let g_omitted = gas_from_result(&post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"eth_call","params":[{{"to":"{}"}}]}}"#,
            format_hex_20(&c_gas),
        ),
    ));
    let g_null = gas_from_result(&post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":6,"method":"eth_call","params":[{{"to":"{}","gas":null}}]}}"#,
            format_hex_20(&c_gas),
        ),
    ));
    let g_exact_cap = gas_from_result(&post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"eth_call","params":[{{"to":"{}","gas":"0x{:x}"}}]}}"#,
            format_hex_20(&c_gas),
            BIG_BLOCK_GAS_LIMIT,
        ),
    ));
    let g_above_cap = gas_from_result(&post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":8,"method":"eth_call","params":[{{"to":"{}","gas":"0xffffffff"}},"latest"]}}"#,
            format_hex_20(&c_gas),
        ),
    ));
    // GAS opcode itself costs 2 gas after 21_000 intrinsic.
    let expected_cap_remaining = BIG_BLOCK_GAS_LIMIT - 21_000 - 2;
    assert_eq!(g_omitted, expected_cap_remaining);
    assert_eq!(g_null, expected_cap_remaining);
    assert_eq!(g_exact_cap, expected_cap_remaining);
    assert_eq!(g_above_cap, expected_cap_remaining);

    // Explicit gas <= 30M is preserved unchanged.
    let g_explicit = gas_from_result(&post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":9,"method":"eth_call","params":[{{"to":"{}","gas":"0x186a0"}}]}}"#,
            format_hex_20(&c_gas),
        ),
    ));
    assert_eq!(g_explicit, 100_000 - 21_000 - 2);

    // Caller gas allowance cap when gas omitted and gasPrice > 0:
    // balance = 50_000_000, value = 10_000_000, gasPrice = 1_000 -> allowance = 40_000 gas.
    let g_allowance = gas_from_result(&post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"eth_call","params":[{{"from":"{}","to":"{}","value":"0x989680","gasPrice":"0x3e8"}}]}}"#,
            format_hex_20(&funded),
            format_hex_20(&c_gas),
        ),
    ));
    assert_eq!(g_allowance, 40_000 - 21_000 - 2);

    // Value exceeding caller balance fails with -32003 insufficient funds.
    let r_insuff = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"eth_call","params":[{{"from":"{}","to":"{}","value":"0x5f5e100"}}]}}"#,
            format_hex_20(&funded),
            format_hex_20(&c_gas),
        ),
    );
    assert_eq!(r_insuff["error"]["code"], -32003, "r_insuff={r_insuff}");
    assert_eq!(
        r_insuff["error"]["message"],
        "insufficient funds for gas * price + value: have 50000000 want 100000000"
    );

    server.stop();
}

#[test]
fn eth_estimate_gas_searches_as_115_does_and_rejects_failures() {
    let dir = TempDir::new("estimate");
    let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();

    // 1. SSTORE contract (exercises EIP-2200 2300 gas stipend requirement):
    // writes calldataload(0) to slot 0.
    let c_sstore = [0x51u8; 20];
    let code_sstore = vec![
        0x60, 0x00, 0x35, // CALLDATALOAD(0)
        0x60, 0x00, 0x55, // SSTORE(0, v)
        0x00, // STOP
    ];
    eng.evm_state_mut().set_contract(
        c_sstore,
        hl_node::evm::keccak256(&code_sstore),
        code_sstore,
    );
    // Pre-populate slot 0 with 1 so clearing to 0 triggers EIP-3529 refund.
    let mut one = [0u8; 32];
    one[31] = 1;
    eng.evm_state_mut().sstore(c_sstore, [0u8; 32], one);

    // 2. Nested CALL contract (exercises EIP-150 63/64ths gas forwarding rule):
    // callee burns gas in a loop; parent calls callee and reverts if subcall fails.
    let c_callee = [0x52u8; 20];
    let code_callee = vec![
        0x60, 0x08, // PUSH1 8 (loop counter)
        0x5b, // JUMPDEST (offset 2)
        0x60, 0x01, 0x90, 0x03, // counter - 1
        0x80, 0x60, 0x02, 0x57, // DUP1; PUSH1 2; JUMPI
        0x50, 0x00, // POP; STOP
    ];
    eng.evm_state_mut().set_contract(
        c_callee,
        hl_node::evm::keccak256(&code_callee),
        code_callee,
    );

    let c_parent = [0x53u8; 20];
    let mut code_parent = vec![
        0x60, 0x00, // retSize
        0x60, 0x00, // retOffset
        0x60, 0x00, // argsSize
        0x60, 0x00, // argsOffset
        0x60, 0x00, // value
        0x73, // PUSH20 c_callee
    ];
    code_parent.extend_from_slice(&c_callee);
    code_parent.extend_from_slice(&[
        0x5a, // GAS (offset 31)
        0xf1, // CALL (offset 32)
        0x60, 0x29, // PUSH1 ok_dest (offset 33..35 -> 41)
        0x57, // JUMPI (offset 35)
        0x60, 0x00, 0x60, 0x00, 0xfd, // REVERT (offsets 36..41)
        0x5b, 0x00, // JUMPDEST (offset 41); STOP
    ]);
    assert_eq!(code_parent[41], 0x5b, "ok_dest must point to JUMPDEST");
    eng.evm_state_mut().set_contract(
        c_parent,
        hl_node::evm::keccak256(&code_parent),
        code_parent,
    );

    // 3. Reverting contract & infinite-loop OOG contract.
    let c_revert = [0x54u8; 20];
    let rev_bytes = abi_error_string("cannot estimate");
    let code_revert = revert_bytecode(&rev_bytes);
    eng.evm_state_mut().set_contract(
        c_revert,
        hl_node::evm::keccak256(&code_revert),
        code_revert,
    );

    // Reverts unless more than 60,000 gas is left.
    let c_guard = [0x56u8; 20];
    let code_guard = vec![
        0x62, 0x00, 0xea, 0x60, 0x5a, 0x11, // GAS > 60000
        0x60, 0x0e, 0x57, // JUMPI ok
        0x60, 0x00, 0x60, 0x00, 0xfd, // REVERT
        0x5b, 0x00, // ok: STOP
    ];
    eng.evm_state_mut()
        .set_contract(c_guard, hl_node::evm::keccak256(&code_guard), code_guard);

    let c_loop = [0x55u8; 20];
    let code_loop = vec![0x5b, 0x60, 0x00, 0x56]; // JUMPDEST; PUSH1 0; JUMP
    eng.evm_state_mut()
        .set_contract(c_loop, hl_node::evm::keccak256(&code_loop), code_loop);

    let root_before = eng.abci_state_root();
    let (shared, server) = start_server(eng);
    let addr = server.local_addr();

    // Plain EOA transfer: exact 21_000 (0x5208).
    let est_eoa = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_estimateGas","params":[{"to":"0x0000000000000000000000000000000000000099"}]}"#,
    );
    assert_eq!(est_eoa["result"], "0x5208", "est_eoa={est_eoa}");

    // Empty contract creation (`to: null`, empty data) needs 53_000. Like #115, the search stops
    // within 1.5%; both literals are results of RE-012-i11361-estimate-gas-search.
    let est_create = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":2,"method":"eth_estimateGas","params":[{"data":"0x"}]}"#,
    );
    assert_eq!(est_create["result"], format!("0x{:x}", 53_793), "est_create={est_create}");

    // Nonzero calldata to EOA: EIP-7623 mode-13 floor = 21_000 + 10 * (4 * 64) = 23_560.
    let nonzero64 = hex_bytes(&[0xffu8; 64]);
    let est_floor = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"eth_estimateGas","params":[{{"to":"0x0000000000000000000000000000000000000099","data":"{nonzero64}"}}]}}"#
        ),
    );
    assert_eq!(parse_u64_hex(est_floor["result"].as_str().unwrap()), 23_897);

    // The estimate works, and what lies 1.5% below it does not: #115 stops there, or earlier when
    // the interval has one element.
    let assert_estimate = |id: u64, tx_obj: &str| -> u64 {
        let est_resp = post_rpc(
            addr,
            &format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"eth_estimateGas","params":[{tx_obj}]}}"#
            ),
        );
        let est = parse_u64_hex(
            est_resp["result"]
                .as_str()
                .unwrap_or_else(|| panic!("expected hex estimate, got {est_resp}")),
        );
        let with_gas = |g: u64| {
            let trimmed = tx_obj.trim().strip_suffix('}').unwrap();
            format!(r#"{trimmed},"gas":"0x{g:x}"}}"#)
        };
        let ok_call = post_rpc(
            addr,
            &format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"eth_call","params":[{}]}}"#,
                id + 100,
                with_gas(est)
            ),
        );
        assert!(ok_call.get("result").is_some(), "eth_call at est={est} failed: {ok_call}");

        let fail_call = post_rpc(
            addr,
            &format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"eth_call","params":[{}]}}"#,
                id + 200,
                with_gas(est - est * 15 / 1_000 - 1)
            ),
        );
        assert!(
            fail_call.get("error").is_some(),
            "eth_call 1.5% below est={est} unexpectedly succeeded: {fail_call}",
        );
        est
    };

    // SSTORE clearing slot 0 -> 0 (EIP-2200 2300 stipend + EIP-3529 refund).
    let zero_word = hex_bytes(&[0u8; 32]);
    let est_clear = assert_estimate(
        10,
        &format!(r#"{{"to":"{}","data":"{zero_word}"}}"#, format_hex_20(&c_sstore)),
    );
    assert!(est_clear > 21_000, "SSTORE clear must exceed base gas: {est_clear}");

    // Same SSTORE clear with EIP-2930 accessList pre-warming slot 0.
    let est_warm = assert_estimate(
        11,
        &format!(
            r#"{{"to":"{}","data":"{zero_word}","accessList":[{{"address":"{}","storageKeys":["{zero_word}"]}}]}}"#,
            format_hex_20(&c_sstore),
            format_hex_20(&c_sstore),
        ),
    );
    // Access list adds 2400 + 1900 intrinsic while saving 2100 cold SLOAD -> higher net intrinsic.
    assert!(est_warm > est_clear, "warm={est_warm} clear={est_clear}");

    // Nested CALL (EIP-150 63/64ths rule).
    let est_nested =
        assert_estimate(12, &format!(r#"{{"to":"{}"}}"#, format_hex_20(&c_parent)));
    assert!(est_nested > 21_000);

    // Reverting contract returns revert error (code 3) with data.
    let est_rev = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":20,"method":"eth_estimateGas","params":[{{"to":"{}"}}]}}"#,
            format_hex_20(&c_revert),
        ),
    );
    assert_eq!(est_rev["error"]["code"], 3, "est_rev={est_rev}");
    assert_eq!(est_rev["error"]["message"], "execution reverted: cannot estimate");
    assert_eq!(est_rev["error"]["data"], hex_bytes(&rev_bytes));

    // Infinite loop runs out of gas at the 30M cap.
    let est_loop = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":21,"method":"eth_estimateGas","params":[{{"to":"{}"}}]}}"#,
            format_hex_20(&c_loop),
        ),
    );
    assert_eq!(est_loop["error"]["code"], -32003, "est_loop={est_loop}");
    assert_eq!(est_loop["error"]["message"], "out of gas: gas required exceeds: 30000000");

    // Explicit gas lower than needed must fail instead of being ignored.
    let est_capped = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":22,"method":"eth_estimateGas","params":[{{"to":"{}","gas":"0x{:x}"}}]}}"#,
            format_hex_20(&c_parent),
            est_nested - est_nested * 15 / 1_000 - 1,
        ),
    );
    assert_eq!(est_capped["error"]["code"], -32003, "est_capped={est_capped}");
    assert_eq!(
        est_capped["error"]["message"],
        format!("out of gas: gas required exceeds: {}", est_nested - est_nested * 15 / 1_000 - 1)
    );

    // A revert that only the request's gas limit causes: #115 runs the transaction again at the
    // block gas limit, sees it succeed and blames the limit.
    let est_guard = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":23,"method":"eth_estimateGas","params":[{{"to":"{}","gas":"0xc350"}}]}}"#,
            format_hex_20(&c_guard),
        ),
    );
    assert_eq!(est_guard["error"]["code"], -32003, "est_guard={est_guard}");
    assert_eq!(est_guard["error"]["message"], "out of gas: gas required exceeds: 50000");

    // Strict read-only invariant.
    let eng_guard = shared.read().unwrap();
    assert_eq!(eng_guard.abci_state_root(), root_before);
    assert_eq!(eng_guard.evm_storage_slot(c_sstore, [0u8; 32]), Some(one));
    drop(eng_guard);
    server.stop();
}

#[test]
fn eth_estimate_gas_caps_explicit_gas_by_caller_balance_allowance() {
    let dir = TempDir::new("allowance-cap");
    let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();

    // Caller with 100_000_000 wei: at gasPrice=1_000, balance allowance is 100_000 gas.
    let caller = [0x61u8; 20];
    eng.evm_state_mut().set_account(
        caller,
        EvmAccountRecord { nonce: 0, balance: 100_000_000, code_hash: [0u8; 32] },
    );
    // Low-balance caller: 10_000_000 wei at gasPrice=1_000 -> allowance 10_000 < 21_000.
    let low_caller = [0x62u8; 20];
    eng.evm_state_mut().set_account(
        low_caller,
        EvmAccountRecord { nonce: 0, balance: 10_000_000, code_hash: [0u8; 32] },
    );

    let (_shared, server) = start_server(eng);
    let addr = server.local_addr();

    // actual_gas (21_000) <= allowance (100_000) < requested_gas (5_000_000):
    // #115 eth_estimateGas caps hi = min(5_000_000, 100_000) and succeeds with 0x5208.
    let est_ok = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_estimateGas","params":[{{"from":"{}","to":"0x0000000000000000000000000000000000000099","gas":"0x4c4b40","gasPrice":"0x3e8"}}]}}"#,
            format_hex_20(&caller),
        ),
    );
    assert_eq!(est_ok["result"], "0x5208", "est_ok={est_ok}");

    // Same request to eth_call fails insufficient funds because #115 eth_call gates 0x2a2fd10 on gas == None.
    let call_fail = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_call","params":[{{"from":"{}","to":"0x0000000000000000000000000000000000000099","gas":"0x4c4b40","gasPrice":"0x3e8"}}]}}"#,
            format_hex_20(&caller),
        ),
    );
    assert_eq!(call_fail["error"]["code"], -32003, "call_fail={call_fail}");

    // allowance (10_000) < actual_gas (21_000) -> eth_estimateGas fails with -32000.
    let est_low = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"eth_estimateGas","params":[{{"from":"{}","to":"0x0000000000000000000000000000000000000099","gas":"0x4c4b40","gasPrice":"0x3e8"}}]}}"#,
            format_hex_20(&low_caller),
        ),
    );
    assert_eq!(est_low["error"]["code"], -32000, "est_low={est_low}");
    assert_eq!(est_low["error"]["message"], "gas required exceeds allowance (10000)");

    // caller_balance < value -> insufficient funds even with explicit gas.
    let est_val = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"eth_estimateGas","params":[{{"from":"{}","to":"0x0000000000000000000000000000000000000099","value":"0x5f5e101","gas":"0x4c4b40","gasPrice":"0x3e8"}}]}}"#,
            format_hex_20(&caller),
        ),
    );
    assert_eq!(est_val["error"]["code"], -32003, "est_val={est_val}");
    assert_eq!(
        est_val["error"]["message"],
        "insufficient funds for gas * price + value: have 100000000 want 100000001"
    );

    server.stop();
}

#[test]
fn eth_call_and_estimate_gas_validate_params_and_ignore_the_block() {
    let dir = TempDir::new("validation");
    let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    eng.apply_block(NodeBlock {
        height: 1,
        round: 1,
        proposer_id: 1,
        tx_payload: Vec::new(),
        evm_kvs_writes: Vec::new(),
    })
    .unwrap();

    let tip_hash = format_hex_32(&eng.block_digest_at_height(1).expect("tip digest"));
    let non_tip_hash = format!("0x{}", "aa".repeat(32));
    // 66-char hash whose numeric value equals height 1 must still parse as BlockId::Hash, not Height(1).
    let hash_shaped_one = format!("0x{}01", "00".repeat(31));
    assert_ne!(tip_hash, hash_shaped_one);

    let (_shared, server) = start_server(eng);
    let addr = server.local_addr();

    for method in ["eth_call", "eth_estimateGas"] {
        // Missing params / empty array -> -32602 with "No more params".
        for body in [
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#),
        ] {
            let r = post_rpc(addr, &body);
            assert_eq!(r["error"]["code"], -32602, "{method} {body} -> {r}");
            assert_eq!(r["error"]["data"], "No more params", "{method} {body} -> {r}");
        }

        // Malformed request objects, duplicate `gas` (#115 0x1e28583), bad hex, bad block_id, bad overrides.
        for params in [
            r#"[123]"#,
            r#"[null]"#,
            r#"["0x00"]"#,
            r#"[{"gas":"0x5208","gas":"0x7530"}]"#,
            r#"[{"gas":"0x"}]"#,
            r#"[{"gas":"0X5208"}]"#,
            r#"[{"gas":"5208"}]"#,
            r#"[{"gas":"0x10000000000000000"}]"#,
            r#"[{"to":"0x1234"}]"#,
            r#"[{"from":"0xzz"}]"#,
            r#"[{"data":"0x1"}]"#,
            r#"[{"value":"0xzz"}]"#,
            r#"[{"gasPrice":"0x1","maxFeePerGas":"0x2"}]"#,
            r#"[{"maxFeePerGas":"0x1","maxPriorityFeePerGas":"0x2"}]"#,
            r#"[{"chainId":"0x1"}]"#,
            r#"[{},"not-a-block"]"#,
            r#"[{},123]"#,
            r#"[{},"latest",123]"#,
            r#"[{},{"blockNumber":"latest","requireCanonical":false}]"#,
            r#"[{},{"blockNumber":"0x1","requireCanonical":true}]"#,
            r#"{"request":{},"block_id":"latest","blockId":"latest"}"#,
        ] {
            let body = format!(r#"{{"jsonrpc":"2.0","id":2,"method":"{method}","params":{params}}}"#);
            let r = post_rpc(addr, &body);
            assert_eq!(r["error"]["code"], -32602, "{method} params={params} -> {r}");
        }

        // Every decodable block argument runs on the current state, as in #115
        // (RE-012-i11361-simulation-context).
        for block_param in [
            r#""earliest""#.to_string(),
            r#""0x0""#.to_string(),
            r#"{"blockNumber":"0x0"}"#.to_string(),
            format!(r#""{non_tip_hash}""#),
            format!(r#""{hash_shaped_one}""#),
            format!(r#"{{"blockHash":"{non_tip_hash}"}}"#),
        ] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"{method}","params":[{{"to":"0x0000000000000000000000000000000000000099"}},{block_param}]}}"#
            );
            let r = post_rpc(addr, &body);
            assert!(r.get("result").is_some(), "{method} block={block_param} -> {r}");
        }

        // Current tip ("latest", "0x1", bare tip hash, EIP-1898 objects, camelCase + unknown named params).
        for params in [
            r#"[{"to":"0x0000000000000000000000000000000000000099"},"0x1"]"#.to_string(),
            format!(r#"[{{"to":"0x0000000000000000000000000000000000000099"}},"{tip_hash}"]"#),
            format!(
                r#"[{{"to":"0x0000000000000000000000000000000000000099"}},{{"blockHash":"{tip_hash}","requireCanonical":true}}]"#
            ),
            r#"[{"to":"0x0000000000000000000000000000000000000099"},null,{}]"#.to_string(),
            r#"[{"to":"0x0000000000000000000000000000000000000099"},{"blockNumber":"latest"}]"#
                .to_string(),
            r#"{"request":{"to":"0x0000000000000000000000000000000000000099"},"block_id":"latest"}"#
                .to_string(),
            r#"{"request":{"to":"0x0000000000000000000000000000000000000099"},"blockId":"latest","ignoredExtra":true}"#
                .to_string(),
        ] {
            let body = format!(r#"{{"jsonrpc":"2.0","id":4,"method":"{method}","params":{params}}}"#);
            let r = post_rpc(addr, &body);
            assert!(r.get("result").is_some(), "{method} params={params} -> {r}");
        }

        // State overrides are applied (RE-012-i11361-state-overrides); an unknown field is refused.
        let ov_body = format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"{method}","params":[{{"to":"0x0000000000000000000000000000000000000099"}},"latest",{{"0x0000000000000000000000000000000000000099":{{"balance":"0x1"}}}}]}}"#
        );
        let r_ov = post_rpc(addr, &ov_body);
        assert!(r_ov.get("result").is_some(), "{method} state overrides -> {r_ov}");
        let r_ov = post_rpc(addr, &ov_body.replace("balance", "storage"));
        assert_eq!(r_ov["error"]["code"], -32602, "{method} unknown override field -> {r_ov}");
    }

    // #115 named aliases: eth_call uses plural state_overrides/stateOverrides & block_overrides/blockOverrides;
    // eth_estimateGas uses singular state_override/stateOverride.
    for params in [
        r#"{"request":{"to":"0x0000000000000000000000000000000000000099"},"blockId":"latest","stateOverrides":{},"blockOverrides":{},"unknown":1}"#,
        r#"{"request":{"to":"0x0000000000000000000000000000000000000099"},"state_overrides":{},"block_overrides":{}}"#,
    ] {
        let r = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":10,"method":"eth_call","params":{params}}}"#),
        );
        assert!(r.get("result").is_some(), "eth_call named={params} -> {r}");
    }
    let r_state_ov = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":11,"method":"eth_call","params":{"request":{"to":"0x0000000000000000000000000000000000000099"},"stateOverrides":{"0x0000000000000000000000000000000000000099":{"balance":"0x1"}}}}"#,
    );
    assert_eq!(r_state_ov["result"], "0x", "eth_call named state overrides -> {r_state_ov}");
    let r_block_ov = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":11,"method":"eth_call","params":{"request":{"to":"0x0000000000000000000000000000000000000099"},"blockOverrides":{"number":"0x2"}}}"#,
    );
    assert_eq!(r_block_ov["result"], "0x", "eth_call named block overrides -> {r_block_ov}");
    for dup in [
        r#"{"request":{},"state_overrides":null,"stateOverrides":null}"#,
        r#"{"request":{},"block_overrides":null,"blockOverrides":null}"#,
    ] {
        let r = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":12,"method":"eth_call","params":{dup}}}"#),
        );
        assert_eq!(r["error"]["code"], -32602, "eth_call dup={dup} -> {r}");
    }

    for params in [
        r#"{"request":{"to":"0x0000000000000000000000000000000000000099"},"blockId":"latest","stateOverride":{},"unknown":1}"#,
        r#"{"request":{"to":"0x0000000000000000000000000000000000000099"},"state_override":{}}"#,
    ] {
        let r = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":13,"method":"eth_estimateGas","params":{params}}}"#),
        );
        assert!(r.get("result").is_some(), "eth_estimateGas named={params} -> {r}");
    }
    for params in [
        r#"{"request":{"to":"0x0000000000000000000000000000000000000099"},"state_override":{"0x0000000000000000000000000000000000000099":{"balance":"0x1"}}}"#,
        r#"{"request":{"to":"0x0000000000000000000000000000000000000099"},"stateOverride":{"0x0000000000000000000000000000000000000099":{"balance":"0x1"}}}"#,
    ] {
        let r = post_rpc(
            addr,
            &format!(r#"{{"jsonrpc":"2.0","id":14,"method":"eth_estimateGas","params":{params}}}"#),
        );
        assert_eq!(r["result"], "0x5208", "eth_estimateGas named overrides={params} -> {r}");
    }
    let r_est_dup = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":15,"method":"eth_estimateGas","params":{"request":{},"state_override":null,"stateOverride":null}}"#,
    );
    assert_eq!(r_est_dup["error"]["code"], -32602, "r_est_dup={r_est_dup}");

    // Extra positional params beyond method arity (5th for eth_call, 4th for eth_estimateGas) -> -32602.
    let r_call_extra = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":6,"method":"eth_call","params":[{},"latest",null,null,null]}"#,
    );
    assert_eq!(r_call_extra["error"]["code"], -32602, "r_call_extra={r_call_extra}");

    let r_est_extra = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_estimateGas","params":[{},"latest",null,null]}"#,
    );
    assert_eq!(r_est_extra["error"]["code"], -32602, "r_est_extra={r_est_extra}");

    // blockOverrides on eth_call are applied (tests/evm_simulation_context.rs); a scalar -> -32602.
    let r_blk_ov = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":8,"method":"eth_call","params":[{"to":"0x0000000000000000000000000000000000000099"},"latest",null,{"number":"0x2"}]}"#,
    );
    assert_eq!(r_blk_ov["result"], "0x", "r_blk_ov={r_blk_ov}");

    let r_blk_ov_bad = post_rpc(
        addr,
        r#"{"jsonrpc":"2.0","id":9,"method":"eth_call","params":[{"to":"0x0000000000000000000000000000000000000099"},"latest",null,42]}"#,
    );
    assert_eq!(r_blk_ov_bad["error"]["code"], -32602, "r_blk_ov_bad={r_blk_ov_bad}");

    server.stop();
}

#[test]
fn hl_node_osaka_p256verify_0x0100_active_and_prague_inactive() {
    let dir = TempDir::new("p256verify");
    let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();

    let alice = [0xa1u8; 20];
    eng.evm_state_mut().set_account(
        alice,
        EvmAccountRecord {
            nonce: 0,
            balance: 10u128.pow(20),
            code_hash: [0u8; 32],
        },
    );

    // RFC 6979 A.2.5 P-256 "sample" (natively high-S; accepted by EIP-7951 & #115 `0x5c1ede0`).
    let input_hex = concat!(
        "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    );
    let input: Vec<u8> = (0..input_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&input_hex[i..i + 2], 16).unwrap())
        .collect();
    let p256_addr = hl_node::evm::p256::P256VERIFY_ADDRESS;

    // 1. Under Prague, 0x0100 is inactive (empty account -> empty output).
    let tx_prague = Transaction::legacy(
        alice,
        TxKind::Call(p256_addr),
        0,
        U256::ZERO,
        input.clone(),
        100_000,
        U256::from_u64(1_000_000_000),
    );
    let mut sink: Vec<L1Effect> = Vec::new();
    let blk_prague = eng
        .build_small_evm_block_and_apply_l1_effects(
            1_700_000_000,
            0,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[tx_prague],
            None,
            &|_, _| false,
            &mut sink,
        )
        .unwrap();
    assert_eq!(blk_prague.receipts[0].1.exit, ExitKind::Success);
    assert!(blk_prague.receipts[0].1.output.is_empty());

    // 2. Under Osaka, 0x0100 verifies the high-S P-256 signature and returns 32-byte 1.
    let tx_osaka = Transaction::legacy(
        alice,
        TxKind::Call(p256_addr),
        1,
        U256::ZERO,
        input,
        100_000,
        U256::from_u64(1_000_000_000),
    );
    let blk_osaka = eng
        .build_small_evm_block_and_apply_l1_effects(
            1_700_000_001,
            0,
            HyperEvmSpecId::Osaka,
            ExecutorConfig::default(),
            &[tx_osaka],
            None,
            &|_, _| false,
            &mut sink,
        )
        .unwrap();
    assert_eq!(blk_osaka.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(blk_osaka.receipts[0].1.output, U256::from_u64(1).to_be_bytes());
}

#[test]
fn eth_call_prague_bls12_381_and_cancun_kzg_precompiles() {
    let dir = TempDir::new("bls12-381-rpc");
    let eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    let root_before = eng.abci_state_root();
    let (shared, server) = start_server(eng);
    let addr = server.local_addr();

    let pad64_hex = |h48: &str| -> String { format!("{}{h48}", "00".repeat(16)) };
    let g1_gen = format!(
        "{}{}",
        pad64_hex(
            "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
        ),
        pad64_hex(
            "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"
        ),
    );
    let g1_2 = format!(
        "0x{}{}",
        pad64_hex(
            "0572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e"
        ),
        pad64_hex(
            "166a9d8cabc673a322fda673779d8e3822ba3ecb8670e461f73bb9021d5fd76a4c56d9d4cd16bd1bba86881979749d28"
        ),
    );
    let g2_gen = format!(
        "{}{}{}{}",
        pad64_hex(
            "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
        ),
        pad64_hex(
            "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
        ),
        pad64_hex(
            "0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801"
        ),
        pad64_hex(
            "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be"
        ),
    );
    let g2_2 = format!(
        "0x{}{}{}{}",
        pad64_hex(
            "1638533957d540a9d2370f17cc7ed5863bc0b995b8825e0ee1ea1e1e4d00dbae81f14b0bf3611b78c952aacab827a053"
        ),
        pad64_hex(
            "0a4edef9c1ed7f729f520e47730a124fd70662a904ba1074728114d1031e1572c6c886f6b57ec72a6178288c47c33577"
        ),
        pad64_hex(
            "0468fb440d82b0630aeb8dca2b5256789a66da69bf91009cbfe6bd221e47aa8ae88dece9764bf3bd999d95d71e4c9899"
        ),
        pad64_hex(
            "0f6d4552fa65dd2638b361543f887136a43253d9c66c411697003f7a13c308f5422e1aa0a59c8967acdefd8b6e36ccf3"
        ),
    );
    let scalar_2 = format!("{}02", "00".repeat(31));
    let map_g1_0 = format!(
        "0x{}{}",
        pad64_hex(
            "11a9a0372b8f332d5c30de9ad14e50372a73fa4c45d5f2fa5097f2d6fb93bcac592f2e1711ac43db0519870c7d0ea415"
        ),
        pad64_hex(
            "092c0f994164a0719f51c24ba3788de240ff926b55f58c445116e8bc6a47cd63392fd4e8e22bdf9feaa96ee773222133"
        ),
    );
    let map_g2_0 = format!(
        "0x{}{}{}{}",
        pad64_hex(
            "018320896ec9eef9d5e619848dc29ce266f413d02dd31d9b9d44ec0c79cd61f18b075ddba6d7bd20b7ff27a4b324bfce"
        ),
        pad64_hex(
            "0a67d12118b5a35bb02d2e86b3ebfa7e23410db93de39fb06d7025fa95e96ffa428a7a27c3ae4dd4b40bd251ac658892"
        ),
        pad64_hex(
            "0260e03644d1a2c321256b3246bad2b895cad13890cbe6f85df55106a0d334604fb143c7a042d878006271865bc35941"
        ),
        pad64_hex(
            "04c69777a43f0bda07679d5805e63f18cf4e0e7c6112ac7f70266d199b4f76ae27c6269a3ceebdae30806e9a76aadf5c"
        ),
    );

    // All 6 Prague BLS12-381 precompiles execute live over `/evm` JSON-RPC `eth_call`.
    let cases: &[(&str, String, &str)] = &[
        ("0x000000000000000000000000000000000000000b", format!("0x{g1_gen}{g1_gen}"), &g1_2),
        ("0x000000000000000000000000000000000000000c", format!("0x{g1_gen}{scalar_2}"), &g1_2),
        ("0x000000000000000000000000000000000000000d", format!("0x{g2_gen}{g2_gen}"), &g2_2),
        ("0x000000000000000000000000000000000000000e", format!("0x{g2_gen}{scalar_2}"), &g2_2),
        ("0x0000000000000000000000000000000000000010", format!("0x{}", "00".repeat(64)), &map_g1_0),
        ("0x0000000000000000000000000000000000000011", format!("0x{}", "00".repeat(128)), &map_g2_0),
    ];
    for (idx, (to, data, expected)) in cases.iter().enumerate() {
        let resp = post_rpc(
            addr,
            &format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"eth_call","params":[{{"to":"{to}","data":"{data}"}}]}}"#,
                idx + 1,
            ),
        );
        assert_eq!(resp["result"], *expected, "eth_call {to} failed: {resp}");
    }

    // 0x0f (BLS12_PAIRING_CHECK): e(G1, G2) * e(-G1, G2) == 1 -> returns 32-byte 1 over live RPC!
    let neg_g1_gen = format!(
        "{}{}",
        pad64_hex(
            "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
        ),
        pad64_hex(
            "114d1d6855d545a8aa7d76c8cf2e21f267816aef1db507c96655b9d5caac42364e6f38ba0ecb751bad54dcd6b939c2ca"
        ),
    );
    let pair_resp = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"eth_call","params":[{{"to":"0x000000000000000000000000000000000000000f","data":"0x{g1_gen}{g2_gen}{neg_g1_gen}{g2_gen}"}}]}}"#,
        ),
    );
    assert_eq!(
        pair_resp["result"],
        format!("0x{}01", "00".repeat(31)),
        "eth_call 0x0f pairing failed: {pair_resp}"
    );

    // 0x0a (KZG_POINT_EVALUATION): real Mainnet degree-2 polynomial p(X) = 3X^2 + 5X + 7 at z = 11, y = 425!
    let kzg_c = "aef231b6b456fa731c3b7cb58fa8ea8318668eabb2f89fd9310a0d4dd64419ae85b79ea1994b30f2a32a45bbbcb7bdd2";
    let kzg_q = "a709792ef53378212880593eba4f2e987577fe11f2fb9914b798c6c17b31487662f5b0ae133b0163bd17f2d2ac9c9737";
    let kzg_c_bytes: Vec<u8> = (0..kzg_c.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&kzg_c[i..i + 2], 16).unwrap())
        .collect();
    let mut kzg_vh = hl_node::evm::sha256::sha256(&kzg_c_bytes);
    kzg_vh[0] = hl_node::evm::bls12_381::KZG_VERSIONED_HASH_VERSION;
    let kzg_z = format!("{}0b", "00".repeat(31)); // 11
    let kzg_y = format!("{}01a9", "00".repeat(30)); // 425
    let kzg_data = format!("{}{kzg_z}{kzg_y}{kzg_c}{kzg_q}", hex_bytes(&kzg_vh));
    let kzg_resp = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":8,"method":"eth_call","params":[{{"to":"0x000000000000000000000000000000000000000a","data":"{kzg_data}"}}]}}"#,
        ),
    );
    assert_eq!(
        kzg_resp["result"],
        hex_bytes(&hl_node::evm::bls12_381::KZG_POINT_EVALUATION_OUTPUT),
        "eth_call 0x0a KZG failed: {kzg_resp}"
    );

    // Invalid KZG proof (wrong y = 426) returns an explicit RPC error without mutating state.
    let kzg_bad_y = format!("{}01aa", "00".repeat(30)); // 426
    let kzg_bad_data = format!("{}{kzg_z}{kzg_bad_y}{kzg_c}{kzg_q}", hex_bytes(&kzg_vh));
    let kzg_bad_resp = post_rpc(
        addr,
        &format!(
            r#"{{"jsonrpc":"2.0","id":9,"method":"eth_call","params":[{{"to":"0x000000000000000000000000000000000000000a","data":"{kzg_bad_data}"}}]}}"#,
        ),
    );
    assert!(kzg_bad_resp.get("error").is_some(), "invalid 0x0a proof must error: {kzg_bad_resp}");

    let eng_guard = shared.read().unwrap();
    assert_eq!(eng_guard.abci_state_root(), root_before);
    drop(eng_guard);
    server.stop();
}
