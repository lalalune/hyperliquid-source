use evm::executor::HyperEvmPrecompiles;
use evm::{
    build_evm_block_and_apply_l1_effects, Address, EvmAccountRecord, EvmBlockKind, EvmStateAdapter,
    ExecutorConfig, ExitKind, HyperEvmBlockEnv, HyperEvmSpecId, Transaction, TxKind, U256,
};

const ALICE: Address = [0xa1; 20];
const COINBASE: Address = [0xc0; 20];
const GWEI: u64 = 1_000_000_000;

#[test]
fn paris_does_not_treat_cancun_kzg_0x0a_as_active_or_prewarmed_precompile() {
    let pre = HyperEvmPrecompiles {
        spec: HyperEvmSpecId::Paris,
        read_provider: None,
    };
    let mut kzg = [0u8; 20];
    kzg[19] = 0x0a;
    assert_eq!(
        pre.warm_addresses().len(),
        9,
        "Paris only has standard precompiles 0x01..=0x09"
    );
    assert!(
        !pre.warm_addresses().contains(&kzg),
        "Paris must not pre-warm Cancun KZG precompile 0x0a"
    );

    let mut st = EvmStateAdapter::new();
    st.set_account(
        ALICE,
        EvmAccountRecord {
            nonce: 0,
            balance: 10u128.pow(18),
            code_hash: [0; 32],
        },
    );

    let tx = Transaction::legacy(
        ALICE,
        TxKind::Call(kzg),
        0,
        U256::ZERO,
        vec![],
        50_000,
        U256::from_u64(GWEI),
    );
    let mut effects = Vec::new();
    let out = build_evm_block_and_apply_l1_effects(
        &mut st,
        HyperEvmBlockEnv::build(
            100,
            1_700_000_000,
            EvmBlockKind::Small,
            0,
            HyperEvmSpecId::Paris,
            0,
            0,
            0,
        ),
        ExecutorConfig {
            coinbase: COINBASE,
            credit_priority_fee: true,
            ..ExecutorConfig::default()
        },
        &[tx],
        None,
        &|_, _| false,
        &mut effects,
    )
    .expect("calling 0x0a under Paris must not abort the block");

    assert_eq!(out.receipts.len(), 1);
    assert_eq!(out.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(out.receipts[0].1.gas_used, 21_000);
}
