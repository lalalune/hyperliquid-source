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

fn run_spec(st: &mut EvmStateAdapter, spec: HyperEvmSpecId, tx: Transaction) -> evm::Receipt {
    let mut effects = Vec::new();
    let out = build_evm_block_and_apply_l1_effects(
        st,
        HyperEvmBlockEnv::build(100, 1_700_000_000, EvmBlockKind::Big, 0, spec, 0, 0, 0),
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
fn paris_selfdestruct_destroys_preexisting_contract_and_burns_self_balance() {
    let mut st = EvmStateAdapter::new();
    st.set_account(
        ALICE,
        EvmAccountRecord {
            nonce: 0,
            balance: 10u128.pow(18),
            code_hash: [0; 32],
        },
    );

    let victim = [0xaa; 20];
    // PUSH20 victim; SELFDESTRUCT
    let mut code = h("73");
    code.extend(victim);
    code.push(0xff);
    let code_hash = keccak256(&code);
    st.set_contract(victim, code_hash, code);
    st.set_account(
        victim,
        EvmAccountRecord {
            nonce: 1,
            balance: 100,
            code_hash,
        },
    );
    st.sstore(
        victim,
        U256::ONE.to_be_bytes(),
        U256::from_u64(7).to_be_bytes(),
    );

    let tx = Transaction::legacy(
        ALICE,
        TxKind::Call(victim),
        0,
        U256::ZERO,
        vec![],
        100_000,
        U256::from_u64(GWEI),
    );
    let r = run_spec(&mut st, HyperEvmSpecId::Paris, tx);
    assert_eq!(r.exit, ExitKind::Success);
    assert!(
        st.account(&victim).is_none(),
        "pre-Cancun SELFDESTRUCT must delete preexisting contract account"
    );
    assert_eq!(
        EvmDatabase::basic(&st, &victim).map_or(U256::ZERO, |i| i.balance),
        U256::ZERO,
        "self-beneficiary balance must be burnt under Paris"
    );
    assert_eq!(
        EvmDatabase::storage(&st, &victim, &U256::ONE),
        U256::ZERO,
        "pre-Cancun SELFDESTRUCT must clear storage"
    );
}

#[test]
fn cancun_selfdestruct_keeps_preexisting_contract_per_eip_6780() {
    let mut st = EvmStateAdapter::new();
    st.set_account(
        ALICE,
        EvmAccountRecord {
            nonce: 0,
            balance: 10u128.pow(18),
            code_hash: [0; 32],
        },
    );

    let victim = [0xab; 20];
    let mut code = h("73");
    code.extend(victim);
    code.push(0xff);
    let code_hash = keccak256(&code);
    st.set_contract(victim, code_hash, code);
    st.set_account(
        victim,
        EvmAccountRecord {
            nonce: 1,
            balance: 100,
            code_hash,
        },
    );
    st.sstore(
        victim,
        U256::ONE.to_be_bytes(),
        U256::from_u64(7).to_be_bytes(),
    );

    let tx = Transaction::legacy(
        ALICE,
        TxKind::Call(victim),
        0,
        U256::ZERO,
        vec![],
        100_000,
        U256::from_u64(GWEI),
    );
    let r = run_spec(&mut st, HyperEvmSpecId::Cancun, tx);
    assert_eq!(r.exit, ExitKind::Success);
    assert!(
        st.account(&victim).is_some(),
        "EIP-6780 under Cancun must preserve preexisting contract"
    );
    assert_eq!(
        EvmDatabase::basic(&st, &victim).map_or(U256::ZERO, |i| i.balance),
        U256::from_u64(100)
    );
    assert_eq!(
        EvmDatabase::storage(&st, &victim, &U256::ONE),
        U256::from_u64(7)
    );
}
