//! End-to-end integration tests for Stream S7 engines (`bridge::Bridge2State`,
//! `evm::EvmStateAdapter` + `HyperEvmBlockEnv` + read precompiles,
//! `evm-rpc` JSON-RPC 2.0 batching + 1 MiB HTTP 413 limit,
//! `info-api::handler::InfoApiServer` backed by live `NodeEngine::info_state_snapshot`)
//! and the 7 newly linked MIT node #115 crates.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hl_node::bridge::{
    BridgeMachineError, BridgeTime, BridgeVoteOutcome, DepositElectorate,
    DepositOutcome, DepositVotePayload, DepositVoter,
    EthEventId, Node115BridgeEvent, ValidatorSetSnapshot, ValidatorStake,
    BRIDGE2_AMOUNT_EXCLUSIVE_MAX, BRIDGE2_ERR_AMOUNT_OUT_OF_RANGE,
    BRIDGE2_ERR_RECOVERY_FAILED, BRIDGE2_ERR_SIGNER_MISMATCH,
};
use hl_node::clearinghouse::spot_clearinghouse::SpotTokenSpec;
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use hl_node::evm::system::{CORE_WRITER_ADDRESS, HYPE_SYSTEM_ADDRESS, IntegerReadInput, WHYPE_SYSTEM_ADDRESS};
use hl_node::evm::{
    HyperEvmSpecId, MIN_BASE_FEE_WEI, OSAKA_TX_GAS_LIMIT_CAP, ReadPrecompileOutput,
    ReadPrecompileProvider, TxAdmissionError,
};
use hl_node::evm_rpc::EVM_RPC_MAX_BODY_BYTES;
use hl_node::global_constants::ChainName;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::info_api::handler::{InfoApiServer, NOT_FROM_LOCALHOST_PREFIX};
use hl_node::node115_assets::pdi::Side;
use hl_node::node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use hl_node::node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
use hl_node::node115_orderbook::tif_name_codec::Tif;

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hl-node-s7-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct L1BlockProvider {
    l1_block: u64,
}

impl ReadPrecompileProvider for L1BlockProvider {
    fn query_read_precompile(
        &self,
        suffix: u16,
        _raw_input: &[u8],
        _decoded_integer: Option<IntegerReadInput>,
    ) -> Result<Vec<u8>, String> {
        if suffix == 0x0809 {
            let mut out = vec![0u8; 32];
            out[24..32].copy_from_slice(&self.l1_block.to_be_bytes());
            Ok(out)
        } else {
            Err(format!("unsupported suffix 0x{suffix:04x}"))
        }
    }
}

#[test]
fn bridge2_quorum_deposit_withdrawal_and_prune_on_node_engine() {
    let dir = temp_dir("bridge2");
    let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();

    let v1 = [0x11u8; 20];
    let v2 = [0x22u8; 20];
    let v3 = [0x33u8; 20];
    let valset = ValidatorSetSnapshot {
        epoch: 1,
        validators: vec![
            ValidatorStake { key: [0x11; 32], hot_address: v1, cold_address: [0x91; 20], power: 40 },
            ValidatorStake { key: [0x22; 32], hot_address: v2, cold_address: [0x92; 20], power: 35 },
            ValidatorStake { key: [0x33; 32], hot_address: v3, cold_address: [0x93; 20], power: 25 },
        ],
    };

    let user = [0xabu8; 20];
    let dest = [0xcdu8; 20];
    let eth_id = EthEventId {
        block_number: 500,
        tx_hash: [0x44u8; 32],
        t: 1,
        event_type: Node115BridgeEvent::Deposit,
        log_index: 0,
    };
    let deposit = DepositVotePayload { user, usd: 5_000_000 };
    let t1 = BridgeTime::new(100, 10, 0);
    let members = std::collections::BTreeSet::new();
    let electorate = DepositElectorate { validators: &valset, members: &members };

    // 40/100 is below strict 2/3 quorum (3*40=120 <= 2*100=200).
    let vote = DepositVoter::Validator;
    let o1 = eng.bridge2_state_mut().vote_eth_deposit(vote(v1), &eth_id, &deposit, t1, electorate);
    assert_eq!(o1, Ok(DepositOutcome::Recorded));
    assert_eq!(eng.bridge2_state().bal, 0);

    // 75/100 satisfies strict 2/3 quorum (3*75=225 > 200) and credits the balance.
    let o2 = eng.bridge2_state_mut().vote_eth_deposit(vote(v2), &eth_id, &deposit, t1, electorate);
    assert_eq!(o2, Ok(DepositOutcome::Finished { credited: true }));
    assert_eq!(eng.bridge2_state().bal, 5_000_000);

    // Negative control: a withdrawal signature for BRIDGE2_AMOUNT_EXCLUSIVE_MAX is 0x154.
    let cap_err = eng
        .bridge2_state_mut()
        .sign_withdrawal(
            v1, user, dest, BRIDGE2_AMOUNT_EXCLUSIVE_MAX, 7, [0u8; 65], &valset, |_, _| None,
        )
        .unwrap_err();
    assert_eq!(cap_err.discriminant(), Some(BRIDGE2_ERR_AMOUNT_OUT_OF_RANGE));

    // Valid withdrawal request debits bridge balance.
    let _payload = eng
        .bridge2_state_mut()
        .request_withdrawal(user, dest, 400_000, 7)
        .unwrap();
    assert_eq!(eng.bridge2_state().bal, 4_600_000);

    // Negative controls on sign_withdrawal: recovery fail (0x7e) and signer mismatch (0x12e).
    let rec_err = eng
        .bridge2_state_mut()
        .sign_withdrawal(v1, user, dest, 400_000, 7, [0u8; 65], &valset, |_, _| None)
        .unwrap_err();
    assert_eq!(rec_err.discriminant(), Some(BRIDGE2_ERR_RECOVERY_FAILED));

    let mis_err = eng
        .bridge2_state_mut()
        .sign_withdrawal(v1, user, dest, 400_000, 7, [1u8; 65], &valset, |_, _| Some(v2))
        .unwrap_err();
    assert_eq!(mis_err.discriminant(), Some(BRIDGE2_ERR_SIGNER_MISMATCH));

    // Sign to quorum & finalize withdrawal.
    assert!(matches!(
        eng.bridge2_state_mut()
            .sign_withdrawal(v1, user, dest, 400_000, 7, [1u8; 65], &valset, |_, _| Some(v1))
            .unwrap(),
        BridgeVoteOutcome::Pending { votes: 1, .. }
    ));
    assert!(matches!(
        eng.bridge2_state_mut()
            .sign_withdrawal(v2, user, dest, 400_000, 7, [2u8; 65], &valset, |_, _| Some(v2))
            .unwrap(),
        BridgeVoteOutcome::QuorumReached { votes: 2, .. }
    ));

    let action = bridge::finalize_vote::FinalizationAction {
        hash: [7; 32],
        nonce: 7,
        amount: 400_000,
        user,
        destination: dest,
    };
    let t2 = BridgeTime::new(100, 20, 0);
    assert!(matches!(
        eng.bridge2_state_mut()
            .vote_withdrawal_finalized(v1, &action, t2, &valset)
            .unwrap(),
        BridgeVoteOutcome::Pending { votes: 1, .. }
    ));
    assert!(matches!(
        eng.bridge2_state_mut()
            .vote_withdrawal_finalized(v2, &action, t2, &valset)
            .unwrap(),
        BridgeVoteOutcome::QuorumReached { votes: 2, .. }
    ));

    // Prune both finalized deposit & withdrawal at cutoff t2.
    let (pruned_dep, pruned_wd) = eng.bridge2_state_mut().prune(t2);
    assert_eq!((pruned_dep, pruned_wd), (1, 1));
    assert_eq!(eng.bridge2_state().last_pruned_deposit_block_number, 500);
    assert!(matches!(
        eng.bridge2_state_mut().vote_eth_deposit(
            vote(v1),
            &EthEventId {
                block_number: 500,
                tx_hash: [0x55u8; 32],
                t: 2,
                event_type: Node115BridgeEvent::Deposit,
                log_index: 1,
            },
            &DepositVotePayload { user, usd: 1 },
            t2,
            electorate,
        ),
        Err(BridgeMachineError::PrunedDepositBlock { block_number: 500, last_pruned: 500 })
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn evm_state_fork_bounds_read_precompiles_and_rpc_batch_with_413_limit() {
    let dir = temp_dir("evm-rpc-batch");
    let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();

    // System contract markers are installed at genesis.
    assert!(eng.evm_state().account(&CORE_WRITER_ADDRESS).is_some());
    assert!(eng.evm_state().account(&HYPE_SYSTEM_ADDRESS).is_some());
    assert!(eng.evm_state().account(&WHYPE_SYSTEM_ADDRESS).is_some());

    // Storage + transient storage + checkpoint/rollback on NodeEngine::evm_state_mut().
    let contract = [0x42u8; 20];
    let slot = [0x01u8; 32];
    let val = [0x77u8; 32];
    let bytecode = vec![0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
    eng.evm_state_mut().set_contract(contract, [0x99u8; 32], bytecode.clone());
    eng.evm_state_mut().sstore(contract, slot, val);

    let cp = eng.evm_state().checkpoint();
    eng.evm_state_mut().sstore(contract, slot, [0xeeu8; 32]);
    eng.evm_state_mut().tstore(contract, slot, [0x55u8; 32]);
    assert_eq!(eng.evm_state().tload(&contract, &slot), [0x55u8; 32]);
    eng.evm_state_mut().rollback(cp);
    assert_eq!(eng.evm_state().storage_peek(&contract, &slot), val);
    assert_eq!(eng.evm_state().tload(&contract, &slot), [0u8; 32]);

    // HyperEvmBlockEnv dual-block + Osaka tx gas cap + 0.1 gwei base fee floor.
    eng.set_using_big_blocks(true);
    let env = eng.evm_block_env(1_700_000_000, 1, HyperEvmSpecId::Osaka);
    assert_eq!(env.base_fee_wei, MIN_BASE_FEE_WEI);
    assert_eq!(env.tx_gas_limit_cap, Some(OSAKA_TX_GAS_LIMIT_CAP));
    assert_eq!(
        eng.admit_evm_tx(1_700_000_000, 1, HyperEvmSpecId::Osaka, OSAKA_TX_GAS_LIMIT_CAP + 1, MIN_BASE_FEE_WEI),
        Err(TxAdmissionError::ExceedsOsakaTxGasCap {
            gas_limit: OSAKA_TX_GAS_LIMIT_CAP + 1,
            tx_gas_cap: OSAKA_TX_GAS_LIMIT_CAP,
        })
    );
    assert_eq!(
        eng.admit_evm_tx(1_700_000_000, 1, HyperEvmSpecId::Osaka, 21_000, MIN_BASE_FEE_WEI - 1),
        Err(TxAdmissionError::GasPriceBelowBaseFee {
            max_fee_wei: MIN_BASE_FEE_WEI - 1,
            base_fee_wei: MIN_BASE_FEE_WEI,
        })
    );
    assert!(eng.admit_evm_tx(1_700_000_000, 1, HyperEvmSpecId::Osaka, 21_000, MIN_BASE_FEE_WEI).is_ok());

    // Read precompile dispatch (0x0809 L1 block number) + OOG negative control.
    eng.apply_block(NodeBlock {
        height: 1,
        round: 1,
        proposer_id: 7,
        tx_payload: b"s7-block-1".to_vec(),
        evm_kvs_writes: vec![],
    })
    .unwrap();
    let provider = L1BlockProvider { l1_block: eng.latest_height() };
    let pc_ok = eng.call_read_precompile(0x0809, &[], 50_000, &provider);
    match pc_ok {
        ReadPrecompileOutput::Ok { gas_used, bytes } => {
            assert_eq!(gas_used, 1000 + 33 * 32);
            assert_eq!(bytes.len(), 32);
            assert_eq!(u64::from_be_bytes(bytes[24..32].try_into().unwrap()), 1);
        }
        other => panic!("expected Ok from 0x0809 precompile, got {other:?}"),
    }
    assert_eq!(
        eng.call_read_precompile(0x0809, &[], 100, &provider),
        ReadPrecompileOutput::OutOfGas
    );

    // Start live loopback LocalHttpServer and verify evm_state fallback + JSON-RPC 2.0 batch + 413.
    let shared = Arc::new(RwLock::new(eng));
    let server = LocalHttpServer::start(
        Arc::clone(&shared),
        HttpServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            serve_info: true,
            serve_evm_rpc: true,
        },
    )
    .unwrap();
    let addr = server.local_addr();

    let batch_req = format!(
        r#"[
            {{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}},
            {{"jsonrpc":"2.0","id":2,"method":"eth_getStorageAt","params":["{}","0x{}","latest"]}},
            {{"jsonrpc":"2.0","id":3,"method":"eth_getCode","params":["{}","latest"]}},
            {{"jsonrpc":"2.0","method":"eth_blockNumber","params":[]}},
            {{"jsonrpc":"2.0","id":4,"method":"eth_nonexistent","params":[]}}
        ]"#,
        format_hex_20(&contract),
        "01".repeat(32),
        format_hex_20(&contract),
    );
    let resp = http_post(addr, "/evm", &batch_req).unwrap();
    assert_eq!(resp.status_code, 200);
    let parsed: Vec<serde_json::Value> = serde_json::from_str(&resp.body).unwrap();
    // Notification (no id) must be omitted, leaving 4 replies.
    assert_eq!(parsed.len(), 4);
    assert_eq!(parsed[0]["result"], "0x3e6");
    assert_eq!(parsed[1]["result"], format!("0x{}", "77".repeat(32)));
    assert_eq!(parsed[2]["result"], "0x602a60005260206000f3");
    assert_eq!(parsed[3]["error"]["code"], -32601);

    // Empty JSON-RPC 2.0 batch -> -32600 Invalid Request.
    let empty_resp = http_post(addr, "/evm", "[]").unwrap();
    assert_eq!(empty_resp.status_code, 200);
    let empty_json: serde_json::Value = serde_json::from_str(&empty_resp.body).unwrap();
    assert_eq!(empty_json["error"]["code"], -32600);

    // All-notification batch -> 204 No Content.
    let notif_resp = http_post(
        addr,
        "/evm",
        r#"[{"jsonrpc":"2.0","method":"eth_chainId","params":[]}]"#,
    )
    .unwrap();
    assert_eq!(notif_resp.status_code, 204);

    // Oversized Content-Length (> 1 MiB EVM_RPC_MAX_BODY_BYTES) -> HTTP 413 Payload Too Large.
    let mut stream = TcpStream::connect(addr).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let oversized_len = EVM_RPC_MAX_BODY_BYTES + 1;
    let raw_req = format!(
        "POST /evm HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(raw_req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp).unwrap();
    assert!(
        raw_resp.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "expected HTTP 413, got: {raw_resp}"
    );
    assert!(raw_resp.contains(&EVM_RPC_MAX_BODY_BYTES.to_string()));

    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn info_api_server_from_live_node_engine_snapshot_and_new_mit_crates() {
    let dir = temp_dir("info-snapshot");
    let mut eng = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();

    let user = [0x12u8; 20];
    let builder = [0x34u8; 20];
    let tok = eng.register_spot_token(SpotTokenSpec {
        name: "HYPE".to_string(),
        sz_decimals: 2,
        wei_decimals: 8,
    });
    eng.credit_spot_user_balance(user, tok, 50_000).unwrap();
    eng.credit_staking_balance(user, 9_000);
    eng.approve_builder_fee(user, builder, 50);
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = NoopOverflowSink;
    eng.books_mut()
        .insert_order(
            7u32,
            InsertOrderRequest {
                oid: 501,
                user,
                side: Side::Bid,
                limit_px: Px(12_500),
                sz: Sz(40),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 1_700_000_010,
                cloid: None,
                builder: None,
            },
            &mut risk,
            &mut sink,
        )
        .unwrap();

    let snap = eng.info_state_snapshot(1_700_000_020);
    let mut api = InfoApiServer::new(snap);
    let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let remote = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

    let spot_meta = api.handle_post(localhost, br#"{"type":"spotMeta"}"#, 0.002);
    assert_eq!(spot_meta.status, 200);
    assert!(spot_meta.body.contains("HYPE"));

    let open_orders = api.handle_post(
        localhost,
        format!(r#"{{"type":"openOrders","user":"{}"}}"#, format_hex_20(&user)).as_bytes(),
        0.003,
    );
    assert_eq!(open_orders.status, 200);
    assert!(open_orders.body.contains("\"oid\":501"));

    let spot_state = api.handle_post(
        localhost,
        format!(
            r#"{{"type":"spotClearinghouseState","user":"{}"}}"#,
            format_hex_20(&user)
        )
        .as_bytes(),
        0.001,
    );
    assert_eq!(spot_state.status, 200);
    assert!(spot_state.body.contains("\"total\":\"50000\""));

    // fileSnapshot localhost gate: remote rejected 403, localhost allowed 200.
    let fs_remote = api.handle_post(remote, br#"{"type":"fileSnapshot"}"#, 0.001);
    assert_eq!(fs_remote.status, 403);
    assert!(fs_remote.body.contains(NOT_FROM_LOCALHOST_PREFIX));

    let fs_local = api.handle_post(localhost, br#"{"type":"fileSnapshot"}"#, 0.001);
    assert_eq!(fs_local.status, 200);
    assert_eq!(api.active_snapshot_readers(), 0);

    // Exercise the 7 newly linked MIT node #115 crates directly.
    let mut r1 = [0u8; 32];
    r1[0] = 1;
    r1[31] = 10;
    let mut r2 = [0u8; 32];
    r2[0] = 1;
    r2[31] = 20;
    let mut r3 = [0u8; 32];
    r3[0] = 2;
    r3[31] = 30;
    let mut adj = [r1, r2, r3];
    let kept = hl_node::node115_adjacent_last::compact(&mut adj);
    assert_eq!(kept, 2);
    assert_eq!(adj[0][31], 20);

    let bits = [1.0f64.to_bits(), 2.0f64.to_bits()];
    assert_eq!(hl_node::node115_fee_window_scan::scan(&bits, 1), None);
    let scan_res = hl_node::node115_fee_window_scan::scan(&bits, 2).unwrap();
    assert!(scan_res.found);

    let sel = hl_node::node115_mixed_tuple_threshold::select([1, 2, 3], [4, 5, 6], 10, 5, 0);
    assert!(sel <= 1);

    let slices = hl_node::node115_rmp_ring_slices::ring_slices(0x1000, 8, 6, 4, 8);
    assert_eq!((slices.first_end - slices.first_start) + (slices.second_end - slices.second_start), 32);

    let keys = [10u64, 20, 30, 40];
    let found = hl_node::node115_wrapped_u64_search::probe(&keys, 4, 0, 30);
    assert!(found.is_some());

    let obs = hl_node::node115_fee_active_scaling::scale(&[0u8; 120], 0);
    let _ = format!("{obs:?}");

    let _meta_fn = hl_node::node115_asset_metadata_encoder::encode;

    let _ = std::fs::remove_dir_all(&dir);
}
