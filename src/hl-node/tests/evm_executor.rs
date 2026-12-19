//! Integration test verifying that `hl-node`'s `NodeEngine` executes HyperEVM small and big
//! blocks (`build_small_evm_block_and_apply_l1_effects` / `build_big_evm_block_and_apply_l1_effects`),
//! commits through the `EvmDatabase`/`EvmDatabaseCommit` adapter, updates `abci_state_root`,
//! and extracts L1 effects from clean-room HyperEVM system contract runtime bytecode.

use std::time::{SystemTime, UNIX_EPOCH};

use hl_node::engine::NodeEngine;
use hl_node::evm::system::{CORE_WRITER_ADDRESS, HYPE_SYSTEM_ADDRESS, WHYPE_SYSTEM_ADDRESS};
use hl_node::evm::{
    EvmAccountRecord, EvmBlockKind, EvmDatabase, ExecutorConfig, ExitKind, HyperEvmSpecId,
    L1Effect, L1EffectSink, Transaction, TxKind, U256,
};
use hl_node::global_constants::ChainName;

/// A Core receiver with a HYPE token (no token map, no user maps).
struct Exchange(Vec<L1Effect>);

impl L1EffectSink for Exchange {
    fn apply(&mut self, effect: &L1Effect) {
        self.0.push(effect.clone());
    }
    fn hype_token(&self) -> Option<u64> {
        Some(150)
    }
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("hl-node-evm-{label}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn node_engine_executes_small_and_big_evm_blocks_and_extracts_l1_effects() {
    let dir = temp_dir("dual-block");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let root_before = engine.abci_state_root();

    engine.install_evm_system_contracts();
    let alice = [0xa1u8; 20];
    {
        let mut st = engine.evm_state_mut();
        st.set_account(
            alice,
            EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0u8; 32] },
        );
    }

    // Small block: HYPE deposit to HypeSystem (`0x2222..2222`) + CoreWriter v1 RawAction (`0x3333..3333`)
    let gas_price = U256::from_u64(1_000_000_000);
    let tx_deposit = Transaction::legacy(
        alice,
        TxKind::Call(HYPE_SYSTEM_ADDRESS),
        0,
        U256::from_u64(7 * 10u64.pow(10)),
        Vec::new(),
        100_000,
        gas_price,
    );
    let mut cw_data = vec![0x17, 0x93, 0x8e, 0x13];
    cw_data.extend_from_slice(&U256::from_u64(32).to_be_bytes());
    // v1 action 4 (`cDeposit`, one `uint64` word) of 0xdead.
    cw_data.extend_from_slice(&U256::from_u64(36).to_be_bytes());
    let mut raw = vec![0x01, 0x00, 0x00, 0x04];
    raw.extend_from_slice(&U256::from_u64(0xdead).to_be_bytes());
    raw.resize(64, 0);
    cw_data.extend_from_slice(&raw);
    let tx_cw = Transaction::legacy(
        alice,
        TxKind::Call(CORE_WRITER_ADDRESS),
        1,
        U256::ZERO,
        cw_data,
        500_000,
        gas_price,
    );

    let mut effects = Exchange(Vec::new());
    let small = engine
        .build_small_evm_block_and_apply_l1_effects(
            1_700_000_000,
            0,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[tx_deposit, tx_cw],
            None,
            &|_, _| false,
            &mut effects,
        )
        .unwrap();
    assert_eq!(small.kind, EvmBlockKind::Small);
    assert_eq!(small.block_gas_limit, 3_000_000);
    assert_eq!(small.receipts.len(), 2);
    assert!(small.receipts.iter().all(|(_, r)| r.exit == ExitKind::Success));
    let got = &effects.0;
    assert_eq!(got.len(), 2);
    assert!(matches!(got[0], L1Effect::Deposit { record, .. }
        if record.user == alice && record.token == 150 && record.amount == 7));
    assert!(matches!(
        &got[1],
        L1Effect::CoreWriterAction { user, version: 1, action_id: 4, payload, .. }
            if *user == alice && payload.as_slice() == U256::from_u64(0xdead).to_be_bytes()
    ));
    assert_ne!(engine.abci_state_root(), root_before);

    // Big block: WHype.deposit() (`0xd0e30db0`) with 4_000_000 gas limit (allowed only in big block)
    let tx_whype = Transaction::legacy(
        alice,
        TxKind::Call(WHYPE_SYSTEM_ADDRESS),
        2,
        U256::from_u64(42_000),
        vec![0xd0, 0xe3, 0x0d, 0xb0],
        4_000_000,
        gas_price,
    );
    let big = engine
        .build_big_evm_block_and_apply_l1_effects(
            1_700_000_001,
            0,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[tx_whype],
            None,
            &|_, _| false,
            &mut effects,
        )
        .unwrap();
    assert_eq!(big.kind, EvmBlockKind::Big);
    assert_eq!(big.block_gas_limit, 30_000_000);
    assert_eq!(big.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(
        EvmDatabase::basic(engine.evm_state(), &WHYPE_SYSTEM_ADDRESS).unwrap().balance,
        U256::from_u64(42_000)
    );

    let _ = std::fs::remove_dir_all(&dir);
}
