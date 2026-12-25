use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use evm::EvmAccountRecord;
use global_constants::ChainName;
use hl_node::engine::{EngineError, NodeBlock, NodeEngine, format_hex_20, format_hex_32};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_get, http_post};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hl-node-s8-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn domain_state_persists_across_restart_and_serves_info_and_evm_rpc() {
    let data_dir = unique_temp_dir("domain-state-rpc");
    let user = [0xab_u8; 20];
    let builder = [0xcd_u8; 20];
    let contract = [0xef_u8; 20];
    let mut slot = [0u8; 32];
    slot[31] = 0x05;
    let mut slot_val = [0u8; 32];
    slot_val[30] = 0x12;
    slot_val[31] = 0x34;
    let bytecode = vec![0x60, 0x80, 0x60, 0x40, 0x52];

    let (blk1_digest, root_hex, cp_dir) = {
        let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &data_dir).expect("open");
        eng.set_using_big_blocks(true);
        let usdc_idx = eng.register_spot_token(SpotTokenSpec {
            name: "USDC".to_string(),
            sz_decimals: 6,
            wei_decimals: 8,
        });
        let hype_idx = eng.register_spot_token(SpotTokenSpec {
            name: "HYPE".to_string(),
            sz_decimals: 2,
            wei_decimals: 8,
        });
        assert_eq!((usdc_idx, hype_idx), (0, 1));
        eng.credit_spot_user_balance(user, 1, 50_000_000)
            .expect("credit spot");
        eng.record_user_nonce(user, 42);
        eng.credit_staking_balance(user, 123_456);
        eng.approve_builder_fee(user, builder, 50);
        eng.apply_block(NodeBlock {
            height: 1,
            round: 2,
            proposer_id: 1,
            tx_payload: b"block-1".to_vec(),
            evm_kvs_writes: vec![],
        })
        .expect("block 1");
        eng.apply_block(NodeBlock {
            height: 2,
            round: 4,
            proposer_id: 2,
            tx_payload: b"block-2".to_vec(),
            evm_kvs_writes: vec![],
        })
        .expect("block 2");
        eng.set_evm_storage_slot(contract, slot, slot_val)
            .expect("set storage");
        eng.set_evm_code(contract, bytecode.clone())
            .expect("set code");
        // The EVM reads need an account. Its nonce is not the action nonce of the user.
        for (address, nonce) in [(user, 9), (contract, 1)] {
            let account = EvmAccountRecord { nonce, balance: 0, code_hash: [0; 32] };
            eng.evm_state_mut().set_account(address, account);
        }
        let blk1_digest = eng.block_digest_at_height(1).expect("blk1 digest");
        let cp_dir = eng.persist_checkpoint().expect("persist");
        (blk1_digest, eng.abci_state_root_hex(), cp_dir)
    };

    // Restart from disk and verify domain state + live /info + /evm endpoints
    {
        let eng = NodeEngine::open_or_restore(ChainName::Testnet, &data_dir).expect("restore");
        assert!(eng.using_big_blocks());
        assert_eq!(eng.block_digest_at_height(1), Some(blk1_digest));
        assert!(eng.evm_block_at(1).is_none());
        assert_eq!(eng.spot_tokens().len(), 2);
        assert_eq!(eng.user_nonce(&user), Some(42));
        assert_eq!(eng.staking_user_balance(&user), 123_456);
        assert_eq!(eng.approved_builder_fee(&user, &builder), Some(50));
        assert_eq!(eng.evm_storage_slot(contract, slot), Some(slot_val));
        assert_eq!(eng.evm_code(contract), Some(bytecode.as_slice()));
        assert_eq!(eng.abci_state_root_hex(), root_hex);

        let shared = Arc::new(RwLock::new(eng));
        let server = LocalHttpServer::start(
            Arc::clone(&shared),
            HttpServerConfig {
                bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                serve_info: true,
                serve_evm_rpc: true,
            },
        )
        .expect("start server");
        let addr = server.local_addr();

        // /info spotClearinghouseState with user returns persisted SpotBalance
        let spot_state = http_post(
            addr,
            "/info",
            &format!(r#"{{"type":"spotClearinghouseState","user":"{}"}}"#, format_hex_20(&user)),
        )
        .expect("spotClearinghouseState");
        assert_eq!(spot_state.status_code, 200);
        assert_eq!(
            spot_state.body,
            r#"{"balances":[{"coin":"HYPE","token":1,"total":"0.5","hold":"0.0","entryNtl":"0.0"}]}"#
        );

        // /info delegatorSummary with user returns persisted staking balance
        let deleg = http_post(
            addr,
            "/info",
            &format!(r#"{{"type":"delegatorSummary","user":"{}"}}"#, format_hex_20(&user)),
        )
        .expect("delegatorSummary");
        assert_eq!(deleg.status_code, 200);
        assert_eq!(
            deleg.body,
            r#"{"delegated":"0.0","undelegated":"0.00123456","totalPendingWithdrawal":"0.0","nPendingWithdrawals":0}"#
        );

        // /info maxBuilderFee returns the approved rate in tenths of a basis point
        let bf = http_post(
            addr,
            "/info",
            &format!(
                r#"{{"type":"maxBuilderFee","user":"{}","builder":"{}"}}"#,
                format_hex_20(&user),
                format_hex_20(&builder)
            ),
        )
        .expect("maxBuilderFee");
        assert_eq!(bf.status_code, 200);
        assert_eq!(bf.body, "50");

        // /evm eth_getBlockByNumber: an L1 block is not an EVM block
        let blk1 = http_post(
            addr,
            "/evm",
            r#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x1",false]}"#,
        )
        .expect("blk 1");
        assert!(blk1.body.contains(r#""message":"invalid block height: 1""#), "{}", blk1.body);
        assert!(!blk1.body.contains(&format_hex_32(&blk1_digest)));

        let future = http_post(
            addr,
            "/evm",
            r#"{"jsonrpc":"2.0","id":2,"method":"eth_getBlockByNumber","params":["0x99",false]}"#,
        )
        .expect("future blk");
        // #115 reads the height without a head comparison; the missing block is -32603
        // (RE-011-i3922-block-number-missing).
        assert_eq!(
            future.body,
            r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":"invalid block height: 153"}}"#
        );
        // pending is null without a read (0x2a0c265).
        let pending = http_post(
            addr,
            "/evm",
            r#"{"jsonrpc":"2.0","id":2,"method":"eth_getBlockByNumber","params":["PENDING",false]}"#,
        )
        .expect("pending blk");
        assert_eq!(pending.body, r#"{"jsonrpc":"2.0","id":2,"result":null}"#);

        // /evm eth_getTransactionCount, eth_getStorageAt, eth_getCode
        let nonce_resp = http_post(
            addr,
            "/evm",
            &format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"eth_getTransactionCount","params":["{}","latest"]}}"#,
                format_hex_20(&user)
            ),
        )
        .expect("nonce");
        assert_eq!(nonce_resp.body, r#"{"jsonrpc":"2.0","id":3,"result":"0x9"}"#);

        let stor_resp = http_post(
            addr,
            "/evm",
            &format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"eth_getStorageAt","params":["{}","0x5","latest"]}}"#,
                format_hex_20(&contract)
            ),
        )
        .expect("storage");
        assert_eq!(
            stor_resp.body,
            format!(r#"{{"jsonrpc":"2.0","id":4,"result":"{}"}}"#, format_hex_32(&slot_val))
        );

        let code_resp = http_post(
            addr,
            "/evm",
            &format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"eth_getCode","params":["{}","latest"]}}"#,
                format_hex_20(&contract)
            ),
        )
        .expect("code");
        assert_eq!(code_resp.body, r#"{"jsonrpc":"2.0","id":5,"result":"0x6080604052"}"#);

        // #115 ignores the block argument (RE-012-i11361-simulation-context)
        let old = http_post(
            addr,
            "/evm",
            &format!(
                r#"{{"jsonrpc":"2.0","id":7,"method":"eth_getCode","params":["{}","0x1"]}}"#,
                format_hex_20(&contract)
            ),
        )
        .expect("old state");
        assert_eq!(old.body, r#"{"jsonrpc":"2.0","id":7,"result":"0x6080604052"}"#);

        // Negative control: invalid address returns JSON-RPC -32602
        let bad_addr = http_post(
            addr,
            "/evm",
            r#"{"jsonrpc":"2.0","id":6,"method":"eth_getTransactionCount","params":["0x1234","latest"]}"#,
        )
        .expect("bad addr");
        assert!(bad_addr.body.contains("-32602"));

        server.stop();
    }

    // Negative control: corrupting ledgers.bin fails restore closed
    fs::write(cp_dir.join("ledgers.bin"), "{not-valid").expect("corrupt ledgers");
    assert!(matches!(
        NodeEngine::open_or_restore(ChainName::Testnet, &data_dir),
        Err(EngineError::CheckpointLoad(_))
    ));

    let _ = fs::remove_dir_all(&data_dir);
}

#[test]
fn compiled_hl_node_live_http_server_clean_shutdown_and_offline_inspection() {
    let bin = env!("CARGO_BIN_EXE_hl-node");
    let data_dir = unique_temp_dir("live-binary-serve");

    // Seed height 1 checkpoint first
    let expected_root = {
        let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &data_dir).expect("open");
        eng.apply_block(NodeBlock {
            height: 1,
            round: 3,
            proposer_id: 0,
            tx_payload: b"live-serve-seed".to_vec(),
            evm_kvs_writes: vec![(b"k".to_vec(), b"v".to_vec())],
        })
        .expect("apply");
        eng.persist_checkpoint().expect("persist");
        eng.abci_state_root_hex()
    };

    // 1. Launch real `hl-node` binary with --http-bind 127.0.0.1:0 --serve-info --serve-evm-rpc
    let mut child = Command::new(bin)
        .args([
            "--chain",
            "Testnet",
            "run-non-validator",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--http-bind",
            "127.0.0.1:0",
            "--serve-info",
            "--serve-evm-rpc",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hl-node");

    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut line = String::new();
    reader.read_line(&mut line).expect("read startup line");
    assert!(line.contains("serving:"), "unexpected startup line: {line}");
    let bind_token = line
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("bind="))
        .expect("bind= token");
    let addr: SocketAddr = bind_token.parse().expect("parse bound addr");

    // 2. Query live /health, /info, /evm over loopback TCP
    let health = http_get(addr, "/health").expect("GET /health");
    assert_eq!(health.status_code, 200);
    assert!(health.body.contains("\"height\":1"));
    assert!(health.body.contains(&expected_root));

    let info = http_post(addr, "/info", r#"{"type":"exchangeStatus"}"#).expect("POST /info");
    assert_eq!(info.status_code, 200);
    assert_eq!(info.body, r#"{"specialStatuses":null,"time":0}"#);

    let evm = http_post(
        addr,
        "/evm",
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#,
    )
    .expect("POST /evm");
    assert_eq!(evm.body, r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#);

    // 3. Trigger clean loopback shutdown -> verifies exit 0 + checkpoint persisted
    let bye = http_post(addr, "/shutdown", "").expect("POST /shutdown");
    assert_eq!(bye.status_code, 200);
    assert!(bye.body.contains("shutting_down"));

    let status = child.wait().expect("wait child");
    assert!(status.success(), "expected clean exit 0, got {status:?}");

    // 4. Verify offline `check-reachability` and `translate-abci-state` subcommands
    let reach = Command::new(bin)
        .args([
            "--chain",
            "Testnet",
            "check-reachability",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("check-reachability");
    assert!(reach.status.success());
    let reach_out = String::from_utf8_lossy(&reach.stdout);
    assert!(reach_out.contains("height=1"));
    assert!(reach_out.contains(&expected_root));

    let summary_path = data_dir.join("summary.json");
    let trans = Command::new(bin)
        .args([
            "--chain",
            "Testnet",
            "translate-abci-state",
            data_dir.to_str().unwrap(),
            summary_path.to_str().unwrap(),
        ])
        .output()
        .expect("translate-abci-state");
    assert!(trans.status.success());
    let summary_txt = fs::read_to_string(&summary_path).expect("read summary");
    assert!(summary_txt.contains(&expected_root));
    assert!(summary_txt.contains("\"height\": 1"));

    // 5. Negative control: invalid --http-bind exits 2
    let bad_bind = Command::new(bin)
        .args([
            "--chain",
            "Testnet",
            "run-non-validator",
            "--http-bind",
            "not-a-socket-addr",
        ])
        .output()
        .expect("bad bind");
    assert_eq!(bad_bind.status.code(), Some(2));

    let _ = fs::remove_dir_all(&data_dir);
}
