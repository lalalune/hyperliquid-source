//! WHype (`0x5555...5555`) is documented as a standard WETH9-compatible wrapper, so the
//! ERC-20 allowance surface (`approve` / `allowance` / `transferFrom` / `totalSupply`)
//! must work and the state-changing entry points must emit the WETH9 events. Before the
//! fix, `approve` and friends reverted on an unknown selector and no event was emitted.

use evm::{
    build_evm_block_and_apply_l1_effects, install_system_contracts, keccak256, Address,
    EvmAccountRecord, EvmStateAdapter, ExecutorConfig, ExitKind, HyperEvmBlockEnv,
    HyperEvmSpecId, L1Effect, Receipt, Transaction, TxKind, U256,
};

const ALICE: Address = [0xa1; 20];
const BOB: Address = [0xb0; 20];
const GWEI: u64 = 1_000_000_000;

fn fund(st: &mut EvmStateAdapter, a: Address, wei: u128) {
    st.set_account(a, EvmAccountRecord { nonce: 0, balance: wei, code_hash: [0; 32] });
}

fn call(from: Address, nonce: u64, value: u64, data: Vec<u8>) -> Transaction {
    Transaction::legacy(
        from,
        TxKind::Call(evm::system::WHYPE_SYSTEM_ADDRESS),
        nonce,
        U256::from_u64(value),
        data,
        200_000,
        U256::from_u64(GWEI),
    )
}

fn selector(sig: &str) -> Vec<u8> {
    keccak256(sig.as_bytes())[..4].to_vec()
}

fn word(v: u64) -> Vec<u8> {
    U256::from_u64(v).to_be_bytes().to_vec()
}

fn addr_word(a: &Address) -> Vec<u8> {
    U256::from_address(a).to_be_bytes().to_vec()
}

fn run(st: &mut EvmStateAdapter, tx: Transaction) -> Receipt {
    let env = HyperEvmBlockEnv::build(
        100,
        1_700_000_000,
        evm::EvmBlockKind::Big,
        0,
        HyperEvmSpecId::Prague,
        0,
        0,
        0,
    );
    let cfg = ExecutorConfig { coinbase: [0xc0; 20], ..ExecutorConfig::default() };
    let mut effects: Vec<L1Effect> = Vec::new();
    let out = build_evm_block_and_apply_l1_effects(
        st,
        env,
        cfg,
        &[tx],
        None,
        &|_, _| false,
        &mut effects,
    )
    .unwrap();
    assert!(out.rejected.is_empty(), "{:?}", out.rejected);
    out.receipts.into_iter().next().unwrap().1
}

fn output_word(receipt: &Receipt) -> U256 {
    U256::from_be_slice(&receipt.output)
}

#[test]
fn whype_approve_allowance_transfer_from_and_events() {
    let mut st = EvmStateAdapter::new();
    install_system_contracts(&mut st);
    fund(&mut st, ALICE, 10u128.pow(20));
    fund(&mut st, BOB, 10u128.pow(20));

    // deposit() credits the caller and emits Deposit(caller, value).
    let r = run(&mut st, call(ALICE, 0, 50_000, selector("deposit()")));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(r.logs.len(), 1);
    assert_eq!(r.logs[0].topics[0], keccak256(b"Deposit(address,uint256)"));
    assert_eq!(r.logs[0].topics[1], U256::from_address(&ALICE).to_be_bytes());
    assert_eq!(r.logs[0].data, word(50_000));

    // approve(BOB, 20_000) returns true and emits Approval(ALICE, BOB, 20_000).
    let mut data = selector("approve(address,uint256)");
    data.extend(addr_word(&BOB));
    data.extend(word(20_000));
    let r = run(&mut st, call(ALICE, 1, 0, data));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(output_word(&r), U256::ONE);
    assert_eq!(r.logs.len(), 1);
    assert_eq!(r.logs[0].topics[0], keccak256(b"Approval(address,address,uint256)"));
    assert_eq!(r.logs[0].topics[1], U256::from_address(&ALICE).to_be_bytes());
    assert_eq!(r.logs[0].topics[2], U256::from_address(&BOB).to_be_bytes());
    assert_eq!(r.logs[0].data, word(20_000));

    // allowance(ALICE, BOB) == 20_000.
    let mut data = selector("allowance(address,address)");
    data.extend(addr_word(&ALICE));
    data.extend(addr_word(&BOB));
    let r = run(&mut st, call(ALICE, 2, 0, data));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(output_word(&r), U256::from_u64(20_000));

    // BOB transferFrom(ALICE, BOB, 12_000) spends the allowance and emits Transfer.
    let mut data = selector("transferFrom(address,address,uint256)");
    data.extend(addr_word(&ALICE));
    data.extend(addr_word(&BOB));
    data.extend(word(12_000));
    let r = run(&mut st, call(BOB, 0, 0, data));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(output_word(&r), U256::ONE);
    assert_eq!(r.logs.len(), 1);
    assert_eq!(r.logs[0].topics[0], keccak256(b"Transfer(address,address,uint256)"));
    assert_eq!(r.logs[0].topics[1], U256::from_address(&ALICE).to_be_bytes());
    assert_eq!(r.logs[0].topics[2], U256::from_address(&BOB).to_be_bytes());
    assert_eq!(r.logs[0].data, word(12_000));

    // Balances moved and the allowance was debited to 8_000.
    let mut data = selector("balanceOf(address)");
    data.extend(addr_word(&ALICE));
    let r = run(&mut st, call(ALICE, 3, 0, data));
    assert_eq!(output_word(&r), U256::from_u64(38_000));
    let mut data = selector("balanceOf(address)");
    data.extend(addr_word(&BOB));
    let r = run(&mut st, call(ALICE, 4, 0, data));
    assert_eq!(output_word(&r), U256::from_u64(12_000));
    let mut data = selector("allowance(address,address)");
    data.extend(addr_word(&ALICE));
    data.extend(addr_word(&BOB));
    let r = run(&mut st, call(ALICE, 5, 0, data));
    assert_eq!(output_word(&r), U256::from_u64(8_000));

    // totalSupply() is the wrapped balance.
    let r = run(&mut st, call(ALICE, 6, 0, selector("totalSupply()")));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(output_word(&r), U256::from_u64(50_000));

    // Spending past the remaining allowance reverts and moves nothing.
    let mut data = selector("transferFrom(address,address,uint256)");
    data.extend(addr_word(&ALICE));
    data.extend(addr_word(&BOB));
    data.extend(word(9_000));
    let r = run(&mut st, call(BOB, 1, 0, data));
    assert_eq!(r.exit, ExitKind::Revert);
    let mut data = selector("balanceOf(address)");
    data.extend(addr_word(&ALICE));
    let r = run(&mut st, call(ALICE, 7, 0, data));
    assert_eq!(output_word(&r), U256::from_u64(38_000));

    // The WHype bytecode of #115 (`0x7a0be5`) keeps balances in slot 3 and allowances in slot 4.
    let slot = |key: Vec<u8>, base: Vec<u8>| keccak256(&[key, base].concat());
    let stored = |st: &EvmStateAdapter, slot: [u8; 32]| {
        U256::from_be_bytes(st.storage_peek(&evm::system::WHYPE_SYSTEM_ADDRESS, &slot))
    };
    let alice_allowances = slot(addr_word(&ALICE), word(4)).to_vec();
    let bob_allowance = slot(addr_word(&BOB), alice_allowances);
    assert_eq!(stored(&st, slot(addr_word(&ALICE), word(3))), U256::from_u64(38_000));
    assert_eq!(stored(&st, bob_allowance), U256::from_u64(8_000));

    // It reads only the low 160 bits of an address, for the slots and for the events.
    let dirty = |address: &Address| {
        let mut word = addr_word(address);
        word[0] = 0xff;
        word
    };
    let mut data = selector("transferFrom(address,address,uint256)");
    data.extend(dirty(&ALICE));
    data.extend(dirty(&BOB));
    data.extend(word(3_000));
    let r = run(&mut st, call(BOB, 2, 0, data));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(r.logs[0].topics[1], U256::from_address(&ALICE).to_be_bytes());
    assert_eq!(r.logs[0].topics[2], U256::from_address(&BOB).to_be_bytes());
    assert_eq!(stored(&st, slot(addr_word(&BOB), word(3))), U256::from_u64(15_000));
    assert_eq!(stored(&st, bob_allowance), U256::from_u64(5_000));
}
