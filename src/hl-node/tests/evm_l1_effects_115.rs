//! End-to-end integration tests for `#115` `0x2c71250` HyperEVM -> L1 effects
//! (`NodeEngine::build_{small,big}_evm_block_and_apply_to_ledgers`).
//!
//! Proves:
//! 1. Exact `#115` `0x2c71250` two-phase ordering (all deposits run BEFORE any
//!    CoreWriter action, even when the CoreWriter tx precedes the deposit tx in the
//!    same block), visible immediately via live HTTP `/info` (`spotClearinghouseState`,
//!    `delegatorSummary`) and identical after `persist_checkpoint()` + `open_or_restore()`.
//! 2. Real ERC-20 `Transfer` deposit (`token_system_address(token)`) plus CoreWriter v1
//!    actions 5 (`CWithdraw`), 6 (`SystemSpotSend`), 7 (`SystemUsdClassTransfer`),
//!    9 (`ApproveAgent3`), and 12 (`SystemApproveBuilderFee`).
//! 3. Fail-closed negative controls: `#115` `0x38c020a` unknown-user gate, insufficient
//!    system balance (`0x106`), insufficient spot for `cDeposit` (`0x2d`), insufficient
//!    builder balance (`0x138`), reverted EVM tx (`0` effects), disabled CoreWriter
//!    action (`0` effects), and unsupported active CoreWriter action (`DeferredUnsupported`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use hl_node::clearinghouse::spot_clearinghouse::SpotTokenSpec;
use hl_node::engine::{
    EvmL1EffectKind, EvmL1EffectOutcome, NodeEngine, format_hex_20,
};
use hl_node::evm::deposit_filter::token_system_address;
use hl_node::evm::deposit_logs::TRANSFER_TOPIC;
use hl_node::evm::system::{
    CORE_WRITER_ADDRESS, HYPE_SYSTEM_ADDRESS, encode_core_writer_frame,
};
use hl_node::evm::{
    EvmAccountRecord, EvmBlockKind, ExecutorConfig, ExitKind, HyperEvmSpecId, Transaction, TxKind,
    U256, keccak256,
};
use hl_node::global_constants::ChainName;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hl-node-evm-l1-effects-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn word_u64(v: u64) -> [u8; 32] {
    U256::from_u64(v).to_be_bytes()
}

fn word_bool(v: bool) -> [u8; 32] {
    word_u64(u64::from(v))
}

fn word_addr(addr: [u8; 20]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..].copy_from_slice(&addr);
    out
}

/// Encode a Solidity `CoreWriter.sendRawAction(bytes)` (`0x17938e13`) call carrying
/// `[version=1, action_id_be24, payload...]`.
fn encode_send_raw_action(action_id: u32, payload: &[u8]) -> Vec<u8> {
    let raw = encode_core_writer_frame(1, action_id, payload).expect("valid CoreWriter v1 frame");
    let mut calldata = vec![0x17, 0x93, 0x8e, 0x13];
    calldata.extend_from_slice(&word_u64(32));
    calldata.extend_from_slice(&word_u64(raw.len() as u64));
    calldata.extend_from_slice(&raw);
    let pad = (32 - (raw.len() % 32)) % 32;
    calldata.resize(calldata.len() + pad, 0);
    calldata
}

/// Encode CoreWriter action 9 `(address,string)` dynamic ABI payload.
fn encode_action9_payload(agent: [u8; 20], name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&word_addr(agent));
    out.extend_from_slice(&word_u64(64));
    out.extend_from_slice(&word_u64(name.len() as u64));
    out.extend_from_slice(name.as_bytes());
    let pad = (32 - (name.len() % 32)) % 32;
    out.resize(out.len() + pad, 0);
    out
}

/// Minimal EVM runtime bytecode that emits `Transfer(CALLER, calldata[0..32], calldata[32..64])`
/// and either `STOP`s (`revert == false`) or `REVERT`s (`revert == true`).
fn erc20_transfer_emitter_bytecode(revert: bool) -> Vec<u8> {
    let mut code = vec![
        0x60, 0x20, // PUSH1 32
        0x60, 0x20, // PUSH1 32 (calldata offset)
        0x60, 0x00, // PUSH1 0 (memory offset)
        0x37, // CALLDATACOPY
        0x60, 0x00, // PUSH1 0
        0x35, // CALLDATALOAD (topic2 = to)
        0x33, // CALLER (topic1 = from)
        0x7f, // PUSH32 TRANSFER_TOPIC (topic0)
    ];
    code.extend_from_slice(&TRANSFER_TOPIC);
    code.extend_from_slice(&[
        0x60, 0x20, // PUSH1 32 (size)
        0x60, 0x00, // PUSH1 0 (offset)
        0xa3, // LOG3
    ]);
    if revert {
        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]); // PUSH1 0; PUSH1 0; REVERT
    } else {
        code.push(0x00); // STOP
    }
    code
}

fn spot_total(engine: &NodeEngine, user: &[u8; 20], token: usize) -> u64 {
    engine
        .spot_user_balances(user)
        .into_iter()
        .find(|(t, _)| *t == token)
        .map_or(0, |(_, bal)| bal.total)
}

fn fund_evm_eoa(engine: &mut NodeEngine, addr: [u8; 20]) {
    let mut st = engine.evm_state_mut();
    st.set_account(
        addr,
        EvmAccountRecord {
            nonce: 0,
            balance: 10u128.pow(20),
            code_hash: [0u8; 32],
        },
    );
}

fn install_contract(engine: &mut NodeEngine, addr: [u8; 20], code: Vec<u8>) {
    let code_hash = keccak256(&code);
    let mut st = engine.evm_state_mut();
    st.insert_code(code_hash, code);
    st.set_account(
        addr,
        EvmAccountRecord {
            nonce: 1,
            balance: 0,
            code_hash,
        },
    );
}

fn register_base_tokens(engine: &mut NodeEngine) -> (usize, usize, usize) {
    let usdc = engine.register_spot_token(SpotTokenSpec {
        name: "USDC".into(),
        sz_decimals: 2,
        wei_decimals: 8,
    });
    let hype = engine.register_spot_token(SpotTokenSpec {
        name: "HYPE".into(),
        sz_decimals: 2,
        wei_decimals: 8,
    });
    let purr = engine.register_spot_token(SpotTokenSpec {
        name: "PURR".into(),
        sz_decimals: 2,
        wei_decimals: 8,
    });
    assert_eq!((usdc, hype, purr), (0, 1, 2));
    (usdc, hype, purr)
}

#[test]
fn same_block_reversed_tx_order_proves_deposits_run_before_core_writer_and_survives_restart() {
    let dir = temp_dir("phase-order-restart");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let (usdc, hype, _) = register_base_tokens(&mut engine);
    engine.install_evm_system_contracts();

    let alice = [0xa1u8; 20];
    fund_evm_eoa(&mut engine, alice);
    // Fund HYPE system address (`0x2222..22`) with 100 HYPE spot wei.
    engine
        .credit_spot_user_balance(HYPE_SYSTEM_ADDRESS, hype, 100)
        .unwrap();
    // Alice already has an L1 account row (`locus.ust` passes `0x38c020a`), with 0 HYPE.
    engine.credit_spot_user_balance(alice, usdc, 0).unwrap();
    assert_eq!(spot_total(&engine, &alice, hype), 0);

    let gas_price = U256::from_u64(1_000_000_000);
    // tx0: CoreWriter v1 action 4 (`cDeposit` 5 HYPE) — appears BEFORE the deposit tx!
    let tx0_cdeposit = Transaction::legacy(
        alice,
        TxKind::Call(CORE_WRITER_ADDRESS),
        0,
        U256::ZERO,
        encode_send_raw_action(4, &word_u64(5)),
        500_000,
        gas_price,
    );
    // tx1: Native HYPE deposit of 7 * 10^10 wei (= 7 L1 spot wei after HYPE_EXPONENT = 10).
    let tx1_deposit = Transaction::legacy(
        alice,
        TxKind::Call(HYPE_SYSTEM_ADDRESS),
        1,
        U256::from_u64(7 * 10u64.pow(10)),
        Vec::new(),
        100_000,
        gas_price,
    );

    let root_before = engine.abci_state_root();
    let token_map = BTreeMap::new();
    let out = engine
        .build_small_evm_block_and_apply_to_ledgers(
            1_700_000_000,
            0,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[tx0_cdeposit, tx1_deposit],
            &token_map,
            None,
            &|_, _| false,
        )
        .unwrap();

    assert_eq!(out.block.kind, EvmBlockKind::Small);
    assert_eq!(out.block.receipts.len(), 2);
    assert!(out.block.receipts.iter().all(|(_, r)| r.exit == ExitKind::Success));

    // Exact #115 `0x2c71250` ordering: Phase 1 deposit (tx1) ran BEFORE Phase 2 cDeposit (tx0).
    assert_eq!(out.effects.len(), 2);
    assert!(matches!(
        out.effects[0].kind,
        EvmL1EffectKind::Deposit {
            tx_index: 1,
            source,
            destination,
            token: 1,
            amount: 7,
            ..
        } if source == HYPE_SYSTEM_ADDRESS && destination == alice
    ));
    assert_eq!(out.effects[0].outcome, EvmL1EffectOutcome::Applied);

    assert!(matches!(
        out.effects[1].kind,
        EvmL1EffectKind::CoreWriterAction {
            tx_index: 0,
            user,
            version: 1,
            action_id: 4,
            action_tag: 0xc4,
            ..
        } if user == alice
    ));
    assert_eq!(out.effects[1].outcome, EvmL1EffectOutcome::Applied);

    assert_eq!(spot_total(&engine, &HYPE_SYSTEM_ADDRESS, hype), 93);
    assert_eq!(spot_total(&engine, &alice, hype), 2);
    assert_eq!(engine.staking_user_balance(&alice), 5);
    let root_after = engine.abci_state_root();
    assert_ne!(root_after, root_before);

    // Persist checkpoint, restart cleanly, and verify state + live HTTP `/info` responses.
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let restored = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    assert_eq!(restored.abci_state_root(), root_after);
    assert_eq!(spot_total(&restored, &HYPE_SYSTEM_ADDRESS, hype), 93);
    assert_eq!(spot_total(&restored, &alice, hype), 2);
    assert_eq!(restored.staking_user_balance(&alice), 5);

    let shared = Arc::new(RwLock::new(restored));
    let server = LocalHttpServer::start(
        shared,
        HttpServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            serve_info: true,
            serve_evm_rpc: true,
        },
    )
    .unwrap();
    let addr = server.local_addr();
    let alice_hex = format_hex_20(&alice);

    let spot_resp = http_post(
        addr,
        "/info",
        &format!(r#"{{"type":"spotClearinghouseState","user":"{alice_hex}"}}"#),
    )
    .unwrap();
    assert_eq!(spot_resp.status_code, 200);
    let spot_json: serde_json::Value = serde_json::from_str(&spot_resp.body).unwrap();
    let hype_row = spot_json["balances"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["coin"] == "HYPE")
        .expect("HYPE balance row in spotClearinghouseState");
    assert_eq!(hype_row["total"], "0.00000002");

    let del_resp = http_post(
        addr,
        "/info",
        &format!(r#"{{"type":"delegatorSummary","user":"{alice_hex}"}}"#),
    )
    .unwrap();
    assert_eq!(del_resp.status_code, 200);
    let del_json: serde_json::Value = serde_json::from_str(&del_resp.body).unwrap();
    assert_eq!(del_json["undelegated"], "0.00000005");

    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn erc20_deposit_and_core_writer_actions_spot_send_withdraw_usd_class_agent_builder() {
    let dir = temp_dir("erc20-and-corewriter");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let (usdc, hype, purr) = register_base_tokens(&mut engine);
    engine.install_evm_system_contracts();

    let alice = [0xa2u8; 20];
    let bob = [0xb2u8; 20];
    let agent = [0xc2u8; 20];
    let builder = [0xd2u8; 20];
    let purr_erc20 = [0xeeu8; 20];

    fund_evm_eoa(&mut engine, alice);
    install_contract(&mut engine, purr_erc20, erc20_transfer_emitter_bytecode(false));

    // Seed perp DEX + builder balance (>= 100 USDC) and Alice's spot USDC + HYPE.
    {
        let mut perps = engine.perps_mut();
        perps.markets.push(PerpMarket {
            name: "BTC".into(),
            sz_decimals: 5,
            margin_table: 0,
            oracle_px: 50_000_000_000,
            mark_px: 50_000_000_000,
        });
        perps.balances.insert(builder, 100_000_000);
    }
    engine
        .credit_spot_user_balance(alice, usdc, 1_000_000_000) // 10.00 USDC (10^-8)
        .unwrap();
    engine
        .credit_spot_user_balance(HYPE_SYSTEM_ADDRESS, hype, 50)
        .unwrap();
    engine
        .credit_spot_user_balance(token_system_address(purr as u64), purr, 50)
        .unwrap();

    // Block 1: deposit 10 HYPE and stake 10 HYPE so Block 2 can test `cWithdraw`.
    let gas_price = U256::from_u64(1_000_000_000);
    let mut token_map = BTreeMap::new();
    token_map.insert(purr_erc20, (purr as u64, 10));

    let b1 = engine
        .build_small_evm_block_and_apply_to_ledgers(
            1_700_000_100,
            0,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[
                Transaction::legacy(
                    alice,
                    TxKind::Call(HYPE_SYSTEM_ADDRESS),
                    0,
                    U256::from_u64(10 * 10u64.pow(10)),
                    Vec::new(),
                    100_000,
                    gas_price,
                ),
                Transaction::legacy(
                    alice,
                    TxKind::Call(CORE_WRITER_ADDRESS),
                    1,
                    U256::ZERO,
                    encode_send_raw_action(4, &word_u64(10)),
                    500_000,
                    gas_price,
                ),
            ],
            &token_map,
            None,
            &|_, _| false,
        )
        .unwrap();
    assert_eq!(b1.effects.len(), 2);
    assert!(b1.effects.iter().all(|r| r.outcome == EvmL1EffectOutcome::Applied));
    assert_eq!(engine.staking_user_balance(&alice), 10);

    // Block 2 (Big block): ERC-20 PURR deposit + actions 6, 5, 7, 9, 12.
    let mut erc20_calldata = Vec::new();
    erc20_calldata.extend_from_slice(&word_addr(token_system_address(purr as u64)));
    erc20_calldata.extend_from_slice(&word_u64(20 * 10u64.pow(10)));

    let mut action6_payload = Vec::new();
    action6_payload.extend_from_slice(&word_addr(bob));
    action6_payload.extend_from_slice(&word_u64(purr as u64));
    action6_payload.extend_from_slice(&word_u64(8));

    let mut action7_payload = Vec::new();
    action7_payload.extend_from_slice(&word_u64(5_000_000)); // 5.00 USDC (10^-6)
    action7_payload.extend_from_slice(&word_bool(true)); // to_perp

    let mut action12_payload = Vec::new();
    action12_payload.extend_from_slice(&word_u64(50));
    action12_payload.extend_from_slice(&word_addr(builder));

    let b2 = engine
        .build_big_evm_block_and_apply_to_ledgers(
            1_700_000_200,
            0,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[
                // tx0: CoreWriter action 6 (`SystemSpotSend`: 8 PURR Alice -> Bob),
                // succeeds ONLY because tx5 ERC-20 deposit runs first in Phase 1!
                Transaction::legacy(
                    alice,
                    TxKind::Call(CORE_WRITER_ADDRESS),
                    2,
                    U256::ZERO,
                    encode_send_raw_action(6, &action6_payload),
                    500_000,
                    gas_price,
                ),
                // tx1: CoreWriter action 5 (`CWithdraw`: 3 HYPE from staking).
                Transaction::legacy(
                    alice,
                    TxKind::Call(CORE_WRITER_ADDRESS),
                    3,
                    U256::ZERO,
                    encode_send_raw_action(5, &word_u64(3)),
                    500_000,
                    gas_price,
                ),
                // tx2: CoreWriter action 7 (`SystemUsdClassTransfer`: 5 USDC spot -> perp).
                Transaction::legacy(
                    alice,
                    TxKind::Call(CORE_WRITER_ADDRESS),
                    4,
                    U256::ZERO,
                    encode_send_raw_action(7, &action7_payload),
                    500_000,
                    gas_price,
                ),
                // tx3: CoreWriter action 9 (`ApproveAgent3`: "evm-bot").
                Transaction::legacy(
                    alice,
                    TxKind::Call(CORE_WRITER_ADDRESS),
                    5,
                    U256::ZERO,
                    encode_send_raw_action(9, &encode_action9_payload(agent, "evm-bot")),
                    500_000,
                    gas_price,
                ),
                // tx4: CoreWriter action 12 (`SystemApproveBuilderFee`: 50 for builder).
                Transaction::legacy(
                    alice,
                    TxKind::Call(CORE_WRITER_ADDRESS),
                    6,
                    U256::ZERO,
                    encode_send_raw_action(12, &action12_payload),
                    500_000,
                    gas_price,
                ),
                // tx5: ERC-20 Transfer 20 PURR to token_system_address(2).
                Transaction::legacy(
                    alice,
                    TxKind::Call(purr_erc20),
                    7,
                    U256::ZERO,
                    erc20_calldata,
                    200_000,
                    gas_price,
                ),
            ],
            &token_map,
            None,
            &|_, _| false,
        )
        .unwrap();

    assert_eq!(b2.block.kind, EvmBlockKind::Big);
    assert_eq!(b2.effects.len(), 6);
    assert!(b2.effects.iter().all(|r| r.outcome == EvmL1EffectOutcome::Applied));

    // Deposit ran first (index 0) even though it was tx5.
    assert!(matches!(
        b2.effects[0].kind,
        EvmL1EffectKind::Deposit {
            tx_index: 5,
            source,
            destination,
            token: 2,
            amount: 20,
            ..
        } if source == token_system_address(2) && destination == alice
    ));
    // Verify resulting L1 ledger states.
    assert_eq!(spot_total(&engine, &token_system_address(purr as u64), purr), 30);
    assert_eq!(spot_total(&engine, &alice, purr), 12);
    assert_eq!(spot_total(&engine, &bob, purr), 8);
    // In #115 `0x3c3ae00`, queued withdrawals keep `user_balances` at 10 while recording
    // 1 pending withdrawal of 3 wei (so `undelegated` = 10 - 3 = 7, `totalPendingWithdrawal` = 3).
    assert_eq!(engine.staking_user_balance(&alice), 10);
    assert_eq!(engine.staking_pending_for_user(&alice), 1);
    assert_eq!(spot_total(&engine, &alice, usdc), 500_000_000);
    assert_eq!(engine.perps().balances.get(&alice).copied(), Some(5_000_000));
    assert_eq!(engine.agent_owner(&agent), Some(alice));
    let named = engine.named_agents(&alice);
    assert_eq!(named.len(), 1);
    assert_eq!(named[0].name, "evm-bot");
    assert_eq!(engine.approved_builder_fee(&alice, &builder), Some(50));

    // Confirm `/info` `delegatorSummary` reports exact #115 `0x3c3ae00` split (7 available, 3 pending).
    let shared = Arc::new(RwLock::new(engine));
    let server = LocalHttpServer::start(
        shared,
        HttpServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            serve_info: true,
            serve_evm_rpc: false,
        },
    )
    .unwrap();
    let del_resp = http_post(
        server.local_addr(),
        "/info",
        &format!(r#"{{"type":"delegatorSummary","user":"{}"}}"#, format_hex_20(&alice)),
    )
    .unwrap();
    assert_eq!(del_resp.status_code, 200);
    let del_json: serde_json::Value = serde_json::from_str(&del_resp.body).unwrap();
    assert_eq!(del_json["undelegated"], "0.00000007");
    assert_eq!(del_json["totalPendingWithdrawal"], "0.00000003");
    assert_eq!(del_json["nPendingWithdrawals"], 1);
    server.stop();

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn negative_controls_user_gate_insufficient_balance_revert_disabled_and_unsupported() {
    let dir = temp_dir("negative-controls");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let (usdc, hype, purr) = register_base_tokens(&mut engine);
    engine.install_evm_system_contracts();

    let alice = [0xa3u8; 20];
    let charlie_unknown = [0xc3u8; 20];
    let poor_builder = [0xd3u8; 20];
    let reverting_erc20 = [0xefu8; 20];

    fund_evm_eoa(&mut engine, alice);
    fund_evm_eoa(&mut engine, charlie_unknown);
    install_contract(
        &mut engine,
        reverting_erc20,
        erc20_transfer_emitter_bytecode(true),
    );
    {
        let mut perps = engine.perps_mut();
        perps.markets.push(PerpMarket {
            name: "BTC".into(),
            sz_decimals: 5,
            margin_table: 0,
            oracle_px: 50_000_000_000,
            mark_px: 50_000_000_000,
        });
        perps.balances.insert(poor_builder, 99_999_999);
    }
    engine.credit_spot_user_balance(alice, usdc, 0).unwrap();
    engine
        .credit_spot_user_balance(HYPE_SYSTEM_ADDRESS, hype, 10)
        .unwrap();
    engine
        .credit_spot_user_balance(token_system_address(purr as u64), purr, 50)
        .unwrap();

    let gas_price = U256::from_u64(1_000_000_000);
    let mut token_map = BTreeMap::new();
    token_map.insert(reverting_erc20, (purr as u64, 10));

    // 1. Unknown user (`0x38c020a`): Charlie has NO L1 account row. His deposit runs,
    //    but his CoreWriter cDeposit is dropped by `CoreWriterUserState` during log scan.
    let unknown_out = engine
        .build_small_evm_block_and_apply_to_ledgers(
            1_700_000_300,
            0,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[
                Transaction::legacy(
                    charlie_unknown,
                    TxKind::Call(HYPE_SYSTEM_ADDRESS),
                    0,
                    U256::from_u64(3 * 10u64.pow(10)),
                    Vec::new(),
                    100_000,
                    gas_price,
                ),
                Transaction::legacy(
                    charlie_unknown,
                    TxKind::Call(CORE_WRITER_ADDRESS),
                    1,
                    U256::ZERO,
                    encode_send_raw_action(4, &word_u64(2)),
                    500_000,
                    gas_price,
                ),
            ],
            &token_map,
            None,
            &|_, _| false,
        )
        .unwrap();
    assert_eq!(unknown_out.effects.len(), 1);
    assert!(matches!(
        unknown_out.effects[0].kind,
        EvmL1EffectKind::Deposit {
            destination,
            amount: 3,
            ..
        } if destination == charlie_unknown
    ));
    assert_eq!(unknown_out.effects[0].outcome, EvmL1EffectOutcome::Applied);
    assert_eq!(spot_total(&engine, &charlie_unknown, hype), 3);
    assert_eq!(engine.staking_user_balance(&charlie_unknown), 0);

    // 2. Mixed negative controls in one block:
    //    - tx0: HYPE deposit of 100 > remaining 7 system balance -> Rejected(0x106)
    //    - tx1: HYPE deposit of 4 <= 7 -> Applied (Alice gets 4 HYPE)
    //    - tx2: cDeposit(9) > 4 -> Rejected(0x2d) while Alice keeps 4 HYPE
    //    - tx3: SystemApproveBuilderFee for poor_builder (< 100 USDC) -> Rejected(0x138)
    //    - tx4: Reverted ERC-20 Transfer -> 0 effects
    //    - tx5: Unsupported active CoreWriter action 10 (`Cancel`) -> DeferredUnsupported(10, 0x89)
    let mut poor_builder_payload = Vec::new();
    poor_builder_payload.extend_from_slice(&word_u64(25));
    poor_builder_payload.extend_from_slice(&word_addr(poor_builder));

    let mut revert_calldata = Vec::new();
    revert_calldata.extend_from_slice(&word_addr(token_system_address(purr as u64)));
    revert_calldata.extend_from_slice(&word_u64(5 * 10u64.pow(10)));

    let mut cancel_payload = Vec::new();
    cancel_payload.extend_from_slice(&word_u64(0)); // asset
    cancel_payload.extend_from_slice(&word_u64(42)); // oid

    let neg = engine
        .build_small_evm_block_and_apply_to_ledgers(
            1_700_000_310,
            0,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[
                Transaction::legacy(
                    alice,
                    TxKind::Call(HYPE_SYSTEM_ADDRESS),
                    0,
                    U256::from_u64(100 * 10u64.pow(10)),
                    Vec::new(),
                    100_000,
                    gas_price,
                ),
                Transaction::legacy(
                    alice,
                    TxKind::Call(HYPE_SYSTEM_ADDRESS),
                    1,
                    U256::from_u64(4 * 10u64.pow(10)),
                    Vec::new(),
                    100_000,
                    gas_price,
                ),
                Transaction::legacy(
                    alice,
                    TxKind::Call(CORE_WRITER_ADDRESS),
                    2,
                    U256::ZERO,
                    encode_send_raw_action(4, &word_u64(9)),
                    500_000,
                    gas_price,
                ),
                Transaction::legacy(
                    alice,
                    TxKind::Call(CORE_WRITER_ADDRESS),
                    3,
                    U256::ZERO,
                    encode_send_raw_action(12, &poor_builder_payload),
                    500_000,
                    gas_price,
                ),
                Transaction::legacy(
                    alice,
                    TxKind::Call(reverting_erc20),
                    4,
                    U256::ZERO,
                    revert_calldata,
                    200_000,
                    gas_price,
                ),
                Transaction::legacy(
                    alice,
                    TxKind::Call(CORE_WRITER_ADDRESS),
                    5,
                    U256::ZERO,
                    encode_send_raw_action(10, &cancel_payload),
                    500_000,
                    gas_price,
                ),
            ],
            &token_map,
            None,
            &|_, _| false,
        )
        .unwrap();

    assert_eq!(neg.block.receipts[4].1.exit, ExitKind::Revert);
    assert_eq!(neg.effects.len(), 5);
    assert_eq!(neg.effects[0].outcome, EvmL1EffectOutcome::Rejected(0x106));
    assert_eq!(neg.effects[1].outcome, EvmL1EffectOutcome::Applied);
    assert_eq!(neg.effects[2].outcome, EvmL1EffectOutcome::Rejected(0x2d));
    assert_eq!(neg.effects[3].outcome, EvmL1EffectOutcome::Rejected(0x138));
    assert_eq!(
        neg.effects[4].outcome,
        EvmL1EffectOutcome::DeferredUnsupported {
            action_id: 10,
            action_tag: 0x89,
        }
    );
    assert_eq!(spot_total(&engine, &alice, hype), 4);
    assert_eq!(engine.staking_user_balance(&alice), 0);
    assert_eq!(spot_total(&engine, &alice, purr), 0);
    assert_eq!(engine.approved_builder_fee(&alice, &poor_builder), None);

    // 3. Disabled CoreWriter action gate (`0x35be2f0`): action 4 disabled -> 0 effects.
    let disabled = engine
        .build_small_evm_block_and_apply_to_ledgers(
            1_700_000_320,
            0,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[Transaction::legacy(
                alice,
                TxKind::Call(CORE_WRITER_ADDRESS),
                6,
                U256::ZERO,
                encode_send_raw_action(4, &word_u64(2)),
                500_000,
                gas_price,
            )],
            &token_map,
            None,
            &|v, id| v == 1 && id == 4,
        )
        .unwrap();
    assert!(disabled.effects.is_empty());
    assert_eq!(spot_total(&engine, &alice, hype), 4);
    assert_eq!(engine.staking_user_balance(&alice), 0);

    let _ = std::fs::remove_dir_all(&dir);
}
