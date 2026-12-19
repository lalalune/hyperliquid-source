use evm::{
    build_evm_block_and_apply_l1_effects, keccak256, Address, EvmAccountRecord, EvmBlockKind,
    EvmStateAdapter, ExecutorConfig, ExitKind, Halt, HyperEvmBlockEnv, HyperEvmSpecId, Transaction,
    TxKind, U256,
};

const ALICE: Address = [0xa1; 20];
const COINBASE: Address = [0xc0; 20];
const GWEI: u64 = 1_000_000_000;

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn run_one(st: &mut EvmStateAdapter, tx: Transaction) -> evm::Receipt {
    let mut effects = Vec::new();
    let out = build_evm_block_and_apply_l1_effects(
        st,
        HyperEvmBlockEnv::build(
            100,
            1_700_000_000,
            EvmBlockKind::Big,
            0,
            HyperEvmSpecId::Prague,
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
    .unwrap();
    assert!(out.rejected.is_empty(), "{:?}", out.rejected);
    out.receipts.into_iter().next().unwrap().1
}

#[test]
fn returndatacopy_checks_out_of_offset_before_memory_expansion() {
    let mut st = EvmStateAdapter::new();
    st.set_account(
        ALICE,
        EvmAccountRecord {
            nonce: 0,
            balance: 10u128.pow(18),
            code_hash: [0; 32],
        },
    );

    // 1. Empty return_data: dst = 0x100000 (1 MiB), src = 0, len = 1, gas below memory expansion.
    let a = [0xaa; 20];
    let code_a = h("60 01 60 00 62 100000 3e 00");
    st.set_contract(a, keccak256(&code_a), code_a);
    let r = run_one(
        &mut st,
        Transaction::legacy(
            ALICE,
            TxKind::Call(a),
            0,
            U256::ZERO,
            vec![],
            30_000,
            U256::from_u64(GWEI),
        ),
    );
    assert_eq!(r.exit, ExitKind::Halt(Halt::OutOfOffset));

    // 2. Empty return_data: dst = U256::MAX, src = 0, len = 1, plenty of gas.
    let b = [0xab; 20];
    let code_b = h("60 01 60 00 7f ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff 3e 00");
    st.set_contract(b, keccak256(&code_b), code_b);
    let r = run_one(
        &mut st,
        Transaction::legacy(
            ALICE,
            TxKind::Call(b),
            1,
            U256::ZERO,
            vec![],
            100_000,
            U256::from_u64(GWEI),
        ),
    );
    assert_eq!(r.exit, ExitKind::Halt(Halt::OutOfOffset));

    // 3. Empty return_data: dst = 0, src = 0, len = 2^32 + 1, plenty of gas.
    let c = [0xac; 20];
    let code_c = h("64 0100000001 60 00 60 00 3e 00");
    st.set_contract(c, keccak256(&code_c), code_c);
    let r = run_one(
        &mut st,
        Transaction::legacy(
            ALICE,
            TxKind::Call(c),
            2,
            U256::ZERO,
            vec![],
            100_000,
            U256::from_u64(GWEI),
        ),
    );
    assert_eq!(r.exit, ExitKind::Halt(Halt::OutOfOffset));

    // 4. Control: zero-length copy at src = 0 with huge dst succeeds without expanding memory.
    let d = [0xad; 20];
    let code_d = h("60 00 60 00 7f ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff 3e 00");
    st.set_contract(d, keccak256(&code_d), code_d);
    let r = run_one(
        &mut st,
        Transaction::legacy(
            ALICE,
            TxKind::Call(d),
            3,
            U256::ZERO,
            vec![],
            30_000,
            U256::from_u64(GWEI),
        ),
    );
    assert_eq!(r.exit, ExitKind::Success);
}
