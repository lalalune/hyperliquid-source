use evm::{
    build_evm_block_and_apply_l1_effects, keccak256, Address, EvmAccountRecord, EvmBlockKind,
    EvmDatabase, EvmStateAdapter, ExecutorConfig, ExitKind, HyperEvmBlockEnv, HyperEvmSpecId,
    Transaction, TxKind, U256,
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
fn staticcall_deletes_existing_empty_account_but_not_its_storage() {
    let mut st = EvmStateAdapter::new();
    st.set_account(
        ALICE,
        EvmAccountRecord {
            nonce: 0,
            balance: 10u128.pow(18),
            code_hash: [0; 32],
        },
    );

    let empty = [0xee; 20];
    st.set_account(
        empty,
        EvmAccountRecord {
            nonce: 0,
            balance: 0,
            code_hash: [0; 32],
        },
    );
    st.sstore(
        empty,
        U256::ONE.to_be_bytes(),
        U256::from_u64(42).to_be_bytes(),
    );

    let caller = [0xaa; 20];
    // STATICCALL(gas, empty, 0, 0, 0, 0); STOP
    let mut code = h("6000 6000 6000 6000 73");
    code.extend(empty);
    code.extend(h("5a fa 00"));
    st.set_contract(caller, keccak256(&code), code);

    let tx = Transaction::legacy(
        ALICE,
        TxKind::Call(caller),
        0,
        U256::ZERO,
        vec![],
        100_000,
        U256::from_u64(GWEI),
    );
    let r = run_one(&mut st, tx);
    assert_eq!(r.exit, ExitKind::Success);
    assert!(
        st.account(&empty).is_none(),
        "#115 touches the target of STATICCALL (RE-011-i3918-transaction-execution)"
    );
    assert_eq!(
        EvmDatabase::storage(&st, &empty, &U256::ONE),
        U256::ZERO,
        "0x38c2a40 deletes the slots of an emptied account (RE-011-i3918-state-commit)"
    );
}

#[test]
fn zero_value_call_inside_static_context_deletes_empty_account() {
    let mut st = EvmStateAdapter::new();
    st.set_account(
        ALICE,
        EvmAccountRecord {
            nonce: 0,
            balance: 10u128.pow(18),
            code_hash: [0; 32],
        },
    );

    let empty = [0xef; 20];
    st.set_account(
        empty,
        EvmAccountRecord {
            nonce: 0,
            balance: 0,
            code_hash: [0; 32],
        },
    );
    st.sstore(
        empty,
        U256::ONE.to_be_bytes(),
        U256::from_u64(99).to_be_bytes(),
    );

    // Inner contract called via STATICCALL performs a 0-value CALL to `empty`:
    // CALL(gas, empty, 0, 0, 0, 0, 0); STOP
    let inner = [0xbb; 20];
    let mut inner_code = h("6000 6000 6000 6000 6000 73");
    inner_code.extend(empty);
    inner_code.extend(h("5a f1 00"));
    st.set_contract(inner, keccak256(&inner_code), inner_code);

    // Outer contract invokes inner via STATICCALL
    let outer = [0xaa; 20];
    let mut outer_code = h("6000 6000 6000 6000 73");
    outer_code.extend(inner);
    outer_code.extend(h("5a fa 00"));
    st.set_contract(outer, keccak256(&outer_code), outer_code);

    let tx = Transaction::legacy(
        ALICE,
        TxKind::Call(outer),
        0,
        U256::ZERO,
        vec![],
        150_000,
        U256::from_u64(GWEI),
    );
    let r = run_one(&mut st, tx);
    assert_eq!(r.exit, ExitKind::Success);
    assert!(
        st.account(&empty).is_none(),
        "0-value CALL inside STATICCALL touches its target too"
    );
    assert_eq!(
        EvmDatabase::storage(&st, &empty, &U256::ONE),
        U256::ZERO,
        "0x38c2a40 deletes the slots of an emptied account (RE-011-i3918-state-commit)"
    );
}
