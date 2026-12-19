use evm::{
    build_evm_block_and_apply_l1_effects, Address, EvmAccountRecord, EvmBlockKind,
    EvmStateAdapter, ExecutorConfig, ExitKind, HyperEvmBlockEnv, HyperEvmSpecId,
    Mode13GasAdmission, Transaction, TxKind, TxRejection, U256,
};

const ALICE: Address = [0xa1; 20];
const COINBASE: Address = [0xc0; 20];
const GWEI: u64 = 1_000_000_000;

fn funded_state() -> EvmStateAdapter {
    let mut st = EvmStateAdapter::new();
    st.set_account(
        ALICE,
        EvmAccountRecord {
            nonce: 0,
            balance: 10u128.pow(18),
            code_hash: [0; 32],
        },
    );
    st
}

fn run_block(st: &mut EvmStateAdapter, spec: HyperEvmSpecId, txs: &[Transaction]) -> evm::BlockOutput {
    let mut effects = Vec::new();
    build_evm_block_and_apply_l1_effects(
        st,
        HyperEvmBlockEnv::build(100, 1_700_000_000, EvmBlockKind::Small, 0, spec, 0, 0, 0),
        ExecutorConfig {
            coinbase: COINBASE,
            credit_priority_fee: true,
            ..ExecutorConfig::default()
        },
        txs,
        None,
        &|_, _| false,
        &mut effects,
    )
    .unwrap()
}

#[test]
fn paris_create_tx_does_not_charge_eip3860_initcode_word_gas() {
    // 64 zero bytes: first byte 0x00 is STOP (0 execution gas, 0 deployed bytes).
    // Paris intrinsic gas  = 21_000 + 32_000 + 64 * 4 = 53_256
    // Cancun intrinsic gas = 53_256 + 2 * (64 / 32)   = 53_260 (EIP-3860)
    let initcode = vec![0x00u8; 64];
    let paris_intrinsic = 53_256;
    let cancun_intrinsic = 53_260;

    // Under Paris: exact Paris intrinsic gas limit must be admitted and charged 53_256.
    let mut st_paris = funded_state();
    let out = run_block(
        &mut st_paris,
        HyperEvmSpecId::Paris,
        &[
            Transaction::legacy(
                ALICE,
                TxKind::Create,
                0,
                U256::ZERO,
                initcode.clone(),
                paris_intrinsic,
                U256::from_u64(GWEI),
            ),
            Transaction::legacy(
                ALICE,
                TxKind::Create,
                1,
                U256::ZERO,
                initcode.clone(),
                60_000,
                U256::from_u64(GWEI),
            ),
        ],
    );
    assert!(out.rejected.is_empty(), "Paris create rejected: {:?}", out.rejected);
    assert_eq!(out.receipts.len(), 2);
    assert_eq!(out.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out.receipts[0].1.gas_used, paris_intrinsic);
    assert_eq!(out.receipts[1].1.exit, ExitKind::Success);
    assert_eq!(out.receipts[1].1.gas_used, paris_intrinsic);

    // Control under Cancun: EIP-3860 IS active, so 53_256 is rejected and 53_260 succeeds.
    let mut st_cancun = funded_state();
    let out_c = run_block(
        &mut st_cancun,
        HyperEvmSpecId::Cancun,
        &[
            Transaction::legacy(
                ALICE,
                TxKind::Create,
                0,
                U256::ZERO,
                initcode.clone(),
                paris_intrinsic,
                U256::from_u64(GWEI),
            ),
            Transaction::legacy(
                ALICE,
                TxKind::Create,
                0,
                U256::ZERO,
                initcode,
                cancun_intrinsic,
                U256::from_u64(GWEI),
            ),
        ],
    );
    assert_eq!(
        out_c.rejected,
        vec![(0, TxRejection::IntrinsicGas(Mode13GasAdmission::InitialExceedsLimit))]
    );
    assert_eq!(out_c.receipts.len(), 1);
    assert_eq!(out_c.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out_c.receipts[0].1.gas_used, cancun_intrinsic);
}
