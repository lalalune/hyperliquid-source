//! WHype `transfer(address,uint256)` / `balanceOf(address)` must clean the
//! address word to its low 160 bits (WETH9 Solidity ABI decoding). Before
//! the fix, a destination word with nonzero padding was debited from the
//! sender but credited to a slot keyed by the dirty word, so the clean
//! recipient's `balanceOf` stayed zero and the funds were stranded.

use evm::{
    build_evm_block_and_apply_l1_effects, install_system_contracts, Address, EvmAccountRecord,
    EvmBlockKind, EvmStateAdapter, ExecutorConfig, ExitKind, HyperEvmBlockEnv, HyperEvmSpecId,
    Transaction, TxKind, U256,
};

const ALICE: Address = [0xa1; 20];
const BOB: Address = [0xb0; 20];

fn call(nonce: u64, value: u64, data: Vec<u8>) -> Transaction {
    Transaction::legacy(
        ALICE,
        TxKind::Call(evm::system::WHYPE_SYSTEM_ADDRESS),
        nonce,
        U256::from_u64(value),
        data,
        200_000,
        U256::from_u64(1_000_000_000),
    )
}

fn run(st: &mut EvmStateAdapter, tx: Transaction) -> Vec<u8> {
    let mut effects = Vec::new();
    let out = build_evm_block_and_apply_l1_effects(
        st,
        HyperEvmBlockEnv::build(100, 1_700_000_000, EvmBlockKind::Big, 0, HyperEvmSpecId::Prague, 0, 0, 0),
        ExecutorConfig { coinbase: [0xc0; 20], credit_priority_fee: true, ..ExecutorConfig::default() },
        &[tx],
        None,
        &|_, _| false,
        &mut effects,
    )
    .unwrap();
    assert!(out.rejected.is_empty(), "{:?}", out.rejected);
    let receipt = &out.receipts[0].1;
    assert_eq!(receipt.exit, ExitKind::Success);
    receipt.output.clone()
}

fn word_with_dirty_padding(address: &Address) -> [u8; 32] {
    let mut word = U256::from_address(address).to_be_bytes();
    word[0] = 0xff;
    word
}

#[test]
fn whype_transfer_and_balance_of_clean_dirty_address_padding() {
    let mut st = EvmStateAdapter::new();
    install_system_contracts(&mut st);
    st.set_account(
        ALICE,
        EvmAccountRecord { nonce: 0, balance: 10u128.pow(18), code_hash: [0; 32] },
    );

    // deposit() 50_000 wei.
    run(&mut st, call(0, 50_000, vec![0xd0, 0xe3, 0x0d, 0xb0]));

    // transfer(dirty BOB, 20_000): padding byte must not strand the credit.
    let mut transfer = vec![0xa9, 0x05, 0x9c, 0xbb];
    transfer.extend_from_slice(&word_with_dirty_padding(&BOB));
    transfer.extend_from_slice(&U256::from_u64(20_000).to_be_bytes());
    let output = run(&mut st, call(1, 0, transfer));
    assert_eq!(U256::from_be_slice(&output), U256::from_u64(1));

    // balanceOf(clean BOB) sees the credit; balanceOf(dirty BOB) agrees.
    for (nonce, word) in [
        (2, U256::from_address(&BOB).to_be_bytes()),
        (3, word_with_dirty_padding(&BOB)),
    ] {
        let mut balance_of = vec![0x70, 0xa0, 0x82, 0x31];
        balance_of.extend_from_slice(&word);
        let output = run(&mut st, call(nonce, 0, balance_of));
        assert_eq!(U256::from_be_slice(&output), U256::from_u64(20_000));
    }

    // Sender was debited exactly once.
    let mut balance_of = vec![0x70, 0xa0, 0x82, 0x31];
    balance_of.extend_from_slice(&U256::from_address(&ALICE).to_be_bytes());
    let output = run(&mut st, call(4, 0, balance_of));
    assert_eq!(U256::from_be_slice(&output), U256::from_u64(30_000));
}
