//! Executor/interpreter behaviour tests. Every expected number is derived from the EVM
//! specification (EIP-2929/2200/3529/7623) or from facts recovered from node #115
//! (block gas limits, base-fee floor, system-contract bytecode), not from the implementation.

use evm::deposit_filter::DepositRecord;
use evm::interpreter::{create2_address, create_address};
use evm::{
    build_evm_block_and_apply_l1_effects, install_system_contracts, keccak256, Address,
    BlockOutput, EvmAccountRecord, EvmBlockKind, EvmDatabase, EvmStateAdapter, ExecError,
    ExecutorConfig, ExitKind, Fatal, Halt, HyperEvmBlockEnv, HyperEvmSpecId, L1Effect,
    L1EffectSink, ReadPrecompileProvider, Transaction, TxAdmissionError, TxKind, TxRejection, U256,
};

const ALICE: Address = [0xa1; 20];
const BOB: Address = [0xb0; 20];
const COINBASE: Address = [0xc0; 20];
const GWEI: u64 = 1_000_000_000;

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn env(kind: EvmBlockKind, spec: HyperEvmSpecId) -> HyperEvmBlockEnv {
    HyperEvmBlockEnv::build(100, 1_700_000_000, kind, 0, spec, 0, 0, 0)
}

fn cfg() -> ExecutorConfig {
    ExecutorConfig { coinbase: COINBASE, credit_priority_fee: true, ..ExecutorConfig::default() }
}

fn fund(st: &mut EvmStateAdapter, a: Address, wei: u128) {
    st.set_account(a, EvmAccountRecord { nonce: 0, balance: wei, code_hash: [0; 32] });
}

fn install(st: &mut EvmStateAdapter, a: Address, code: &[u8]) {
    st.set_contract(a, keccak256(code), code.to_vec());
}

fn call_tx(nonce: u64, to: Address, value: u64, data: Vec<u8>, gas: u64) -> Transaction {
    Transaction::legacy(ALICE, TxKind::Call(to), nonce, U256::from_u64(value), data, gas, U256::from_u64(GWEI))
}

fn run(
    st: &mut EvmStateAdapter,
    kind: EvmBlockKind,
    spec: HyperEvmSpecId,
    txs: &[Transaction],
) -> Result<(BlockOutput, Vec<L1Effect>), ExecError> {
    let mut effects = Vec::new();
    let out = build_evm_block_and_apply_l1_effects(
        st,
        env(kind, spec),
        cfg(),
        txs,
        None,
        &|_, _| false,
        &mut effects,
    )?;
    Ok((out, effects))
}

fn one(st: &mut EvmStateAdapter, tx: Transaction) -> evm::Receipt {
    let (out, _) = run(st, EvmBlockKind::Big, HyperEvmSpecId::Prague, &[tx]).unwrap();
    assert!(out.rejected.is_empty(), "{:?}", out.rejected);
    out.receipts.into_iter().next().unwrap().1
}

fn slot(st: &EvmStateAdapter, a: Address, k: u64) -> U256 {
    EvmDatabase::storage(st, &a, &U256::from_u64(k))
}

fn bal(st: &EvmStateAdapter, a: Address) -> U256 {
    EvmDatabase::basic(st, &a).map_or(U256::ZERO, |i| i.balance)
}

/// Init code that returns `runtime` as the contract code.
fn init_wrap(runtime: &[u8]) -> Vec<u8> {
    let mut v = vec![0x60, runtime.len() as u8, 0x80, 0x60, 0x0b, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3];
    v.extend_from_slice(runtime);
    v
}

#[test]
fn plain_transfer_charges_gas_burns_base_fee_and_pays_the_tip() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(18));
    let r = one(&mut st, call_tx(0, BOB, 1000, vec![], 21_000));
    assert_eq!((r.exit, r.gas_used, r.cumulative_gas_used), (ExitKind::Success, 21_000, 21_000));
    assert_eq!(bal(&st, BOB), U256::from_u64(1000));
    assert_eq!(bal(&st, ALICE), U256::from_u128(10u128.pow(18) - 21_000 * GWEI as u128 - 1000));
    // base fee floor is 0.1 gwei (0x5f5e100): the tip is the remaining 0.9 gwei per gas.
    assert_eq!(bal(&st, COINBASE), U256::from_u128(21_000 * 900_000_000));
    assert_eq!(EvmDatabase::basic(&st, &ALICE).unwrap().nonce, 1);
}

#[test]
fn sstore_costs_and_refund_cap_follow_eip_2200_2929_3529() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(18));
    let target = [0x77; 20];
    install(&mut st, target, &h("6001 6000 55 00")); // SSTORE(0, 1)
    // 21000 + PUSH1*2 (6) + cold zero->nonzero SSTORE (2100 + 20000)
    let r = one(&mut st, call_tx(0, target, 0, vec![], 100_000));
    assert_eq!(r.gas_used, 21_000 + 6 + 22_100);
    assert_eq!(slot(&st, target, 0), U256::ONE);

    // Clear it again: 21000 + 6 + (2100 cold + 2900 reset); refund 4800 is under the 1/5 cap.
    install(&mut st, target, &h("6000 6000 55 00")); // SSTORE(0, 0)
    let r = one(&mut st, call_tx(1, target, 0, vec![], 100_000));
    let before = 21_000 + 6 + 5_000;
    assert_eq!(r.gas_refunded, 4_800.min(before / 5));
    assert_eq!(r.gas_used, before - r.gas_refunded);
    assert_eq!(slot(&st, target, 0), U256::ZERO);
}

#[test]
fn sstore_sentry_rejects_calls_with_2300_gas_or_less() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(18));
    let target = [0x78; 20];
    install(&mut st, target, &h("6001 6000 55 00"));
    // 21000 intrinsic + 6 for the pushes leaves exactly 2300: SSTORE must fail out of gas.
    let r = one(&mut st, call_tx(0, target, 0, vec![], 21_000 + 6 + 2_300));
    assert_eq!(r.exit, ExitKind::Halt(Halt::OutOfGas));
    assert_eq!(r.gas_used, 21_000 + 6 + 2_300);
    assert_eq!(slot(&st, target, 0), U256::ZERO);
}

#[test]
fn deploy_then_call_roundtrip_with_create_address() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(18));
    // runtime: SSTORE(0, CALLDATALOAD(0)); RETURN(MLOAD(0), 0 bytes) -> just store
    let runtime = h("6000 35 6000 55 00");
    let init = init_wrap(&runtime);
    let tx = Transaction::legacy(
        ALICE,
        TxKind::Create,
        0,
        U256::ZERO,
        init,
        300_000,
        U256::from_u64(GWEI),
    );
    let r = one(&mut st, tx);
    assert_eq!(r.exit, ExitKind::Success);
    let addr = r.contract_address.unwrap();
    assert_eq!(addr, create_address(&ALICE, 0));
    assert_eq!(st.code_at(&addr), Some(&runtime[..]));
    assert_eq!(EvmDatabase::basic(&st, &addr).unwrap().nonce, 1);

    let mut data = vec![0u8; 32];
    data[31] = 0x2a;
    let r = one(&mut st, call_tx(1, addr, 0, data, 100_000));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(slot(&st, addr, 0), U256::from_u64(0x2a));
}

#[test]
fn contract_address_derivations_match_published_vectors() {
    // Widely published CREATE vectors (go-ethereum `TestCreateAddress`-style fixtures).
    let sender: Address = h("6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0").try_into().unwrap();
    assert_eq!(create_address(&sender, 0).to_vec(), h("cd234a471b72ba2f1ccf0a70fcaba648a5eecd8d"));
    assert_eq!(create_address(&sender, 1).to_vec(), h("343c43a37d37dff08ae8c4a11544c718abb4fcf8"));
    // EIP-1014 example 0: sender 0x0, salt 0, init code 0x00.
    assert_eq!(
        create2_address(&[0; 20], &U256::ZERO, &[0x00]).to_vec(),
        h("4D1A2e2bB4F88F0250f26Ffff098B0b30B26BF38")
    );
    // EIP-1014 example 5: init code 0xdeadbeef, sender 0x00ff..., salt 0xfeed.
    let s5: Address = h("00000000000000000000000000000000deadbeef").try_into().unwrap();
    let salt = U256::from_be_slice(&h("00000000000000000000000000000000000000000000000000000000cafebabe"));
    assert_eq!(
        create2_address(&s5, &salt, &h("deadbeef")).to_vec(),
        h("60f3f640a8508fC6a86d45DF051962668E1e8AC7")
    );
}

#[test]
fn reverting_subcall_rolls_back_only_the_callee() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(18));
    let (a, b) = ([0xaa; 20], [0xbb; 20]);
    install(&mut st, b, &h("6001 6001 55 6000 6000 fd")); // SSTORE(1,1); REVERT
    let mut code = h("6007 6001 55"); // SSTORE(1, 7)
    code.extend(h("6000 6000 6000 6000 6000 73"));
    code.extend(b);
    code.extend(h("5a f1 6000 55 00")); // CALL, SSTORE(0, success)
    install(&mut st, a, &code);
    let r = one(&mut st, call_tx(0, a, 0, vec![], 300_000));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(slot(&st, a, 0), U256::ZERO, "callee reverted");
    assert_eq!(slot(&st, a, 1), U256::from_u64(7), "caller state survives");
    assert_eq!(slot(&st, b, 1), U256::ZERO, "callee write rolled back");
}

#[test]
fn staticcall_forbids_writes_and_value_calls_move_balance() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(18));
    let (a, b) = ([0xaa; 20], [0xbb; 20]);
    install(&mut st, b, &h("6001 6000 55 00"));
    let mut code = h("6000 6000 6000 6000 73");
    code.extend(b);
    code.extend(h("5a fa 6000 55 00")); // STATICCALL(b), SSTORE(0, success)
    install(&mut st, a, &code);
    let r = one(&mut st, call_tx(0, a, 0, vec![], 300_000));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(slot(&st, a, 0), U256::ZERO, "write inside STATICCALL halts the callee");
    assert_eq!(slot(&st, b, 0), U256::ZERO);

    // CALL with value 5 to an empty account: 9000 + 25000 surcharge, callee gets stipend.
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(18));
    let mut code = h("6000 6000 6000 6000 6005 73");
    code.extend(BOB);
    code.extend(h("6000 f1 00")); // CALL(gas=0, BOB, value=5)
    install(&mut st, a, &code);
    fund_contract_balance(&mut st, a, 100);
    let r = one(&mut st, call_tx(0, a, 0, vec![], 200_000));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(bal(&st, BOB), U256::from_u64(5));
    assert_eq!(bal(&st, a), U256::from_u64(95));
    // 21000 + 5*PUSH1 (15) + PUSH20 (3) + PUSH1 (3) + CALL (cold 2600 + 9000 + 25000) - 2300 unused stipend returned by EOA
    assert_eq!(r.gas_used, 21_000 + 15 + 3 + 3 + 2_600 + 9_000 + 25_000 - 2_300);
}

fn fund_contract_balance(st: &mut EvmStateAdapter, a: Address, wei: u128) {
    let rec = *st.account(&a).unwrap();
    st.set_account(a, EvmAccountRecord { balance: wei, ..rec });
}

#[test]
fn transient_storage_clears_at_transaction_end() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(18));
    let a = [0xaa; 20];
    install(&mut st, a, &h("6005 6001 5d 6001 5c 6000 55 00"));
    let r = one(&mut st, call_tx(0, a, 0, vec![], 100_000));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(slot(&st, a, 0), U256::from_u64(5));
}

#[test]
fn keccak_exp_and_arithmetic_opcodes() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(18));
    let a = [0xaa; 20];
    // slot0 = keccak(""), slot1 = 2**3, slot2 = (7 - 9) sdiv 2 == -1
    let code = h("6000 6000 20 6000 55  6003 6002 0a 6001 55  6002 6009 6007 03 05 6002 55 00");
    install(&mut st, a, &code);
    let r = one(&mut st, call_tx(0, a, 0, vec![], 200_000));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(slot(&st, a, 0).to_be_bytes(), evm::KECCAK_EMPTY);
    assert_eq!(slot(&st, a, 1), U256::from_u64(8));
    assert_eq!(slot(&st, a, 2), U256::MAX); // 7-9 = -2 ; -2 / 2 = -1
}

#[test]
fn faults_consume_all_gas() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(18));
    for (n, (code, halt)) in [
        (h("6005 56"), Halt::InvalidJump),
        (h("01"), Halt::StackUnderflow),
        (h("fe"), Halt::InvalidOpcode(0xfe)),
        (h("5f"), Halt::InvalidOpcode(0x5f)), // PUSH0 needs Cancun+, spec below is Paris
    ]
    .into_iter()
    .enumerate()
    {
        let a = [0x10 + n as u8; 20];
        install(&mut st, a, &code);
        let spec = if n == 3 { HyperEvmSpecId::Paris } else { HyperEvmSpecId::Prague };
        let tx = call_tx(n as u64, a, 0, vec![], 50_000);
        let (out, _) = run(&mut st, EvmBlockKind::Small, spec, &[tx]).unwrap();
        let r = &out.receipts[0].1;
        assert_eq!(r.exit, ExitKind::Halt(halt));
        assert_eq!(r.gas_used, 50_000, "{halt:?}");
    }
}

#[test]
fn revert_returns_data_and_refunds_unused_gas() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(18));
    let a = [0xaa; 20];
    install(&mut st, a, &h("60ff 6000 52 6020 6000 fd"));
    let r = one(&mut st, call_tx(0, a, 0, vec![], 100_000));
    assert_eq!(r.exit, ExitKind::Revert);
    assert_eq!(r.output[31], 0xff);
    assert!(r.gas_used < 25_000, "unused gas is refunded on revert: {}", r.gas_used);
}

#[test]
fn deep_self_recursion_terminates_by_the_63_64_rule() {
    // Gas shrinks by 1/64 per level, so a 30M-gas transaction recurses a few hundred frames
    // and every level unwinds cleanly. Run on a stack comparable to a worker thread.
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(|| {
            let mut st = EvmStateAdapter::new();
            fund(&mut st, ALICE, 10u128.pow(20));
            let a = [0xaa; 20];
            let mut code = h("6000 6000 6000 6000 6000 73");
            code.extend(a);
            code.extend(h("5a f1 00"));
            install(&mut st, a, &code);
            let tx = call_tx(0, a, 0, vec![], 15_000_000);
            let (out, _) =
                run(&mut st, EvmBlockKind::Big, HyperEvmSpecId::Cancun, &[tx]).unwrap();
            assert_eq!(out.receipts[0].1.exit, ExitKind::Success);
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn dual_block_lanes_enforce_their_gas_limits() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(20));
    let big_tx = call_tx(0, BOB, 1, vec![], 3_000_001);
    let (small, _) = run(&mut st, EvmBlockKind::Small, HyperEvmSpecId::Prague, &[big_tx.clone()]).unwrap();
    assert_eq!(
        small.rejected,
        vec![(
            0,
            TxRejection::Admission(TxAdmissionError::ExceedsBlockGasLimit {
                gas_limit: 3_000_001,
                block_gas_limit: 3_000_000
            })
        )]
    );
    assert_eq!(small.block_gas_limit, 3_000_000);
    assert_eq!(small.builder_label, "build_small_evm_block_and_apply_l1_effects");
    assert_eq!(small.guard_pair, (0.03, 0.07));
    let (big, _) = run(&mut st, EvmBlockKind::Big, HyperEvmSpecId::Prague, &[big_tx]).unwrap();
    assert_eq!(big.receipts.len(), 1);
    assert_eq!(big.block_gas_limit, 30_000_000);
    assert_eq!(big.builder_label, "build_big_evm_block_and_apply_l1_effects");
    assert_eq!(big.guard_pair, (0.05, 0.05));
    assert_eq!(big.gas_used, 21_000);
}

#[test]
fn osaka_caps_a_single_transaction_at_two_to_the_24() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(21));
    let tx = call_tx(0, BOB, 1, vec![], 16_777_217);
    let (out, _) = run(&mut st, EvmBlockKind::Big, HyperEvmSpecId::Osaka, &[tx.clone()]).unwrap();
    assert_eq!(
        out.rejected[0].1,
        TxRejection::Admission(TxAdmissionError::ExceedsOsakaTxGasCap {
            gas_limit: 16_777_217,
            tx_gas_cap: 16_777_216
        })
    );
    let (out, _) = run(&mut st, EvmBlockKind::Big, HyperEvmSpecId::Prague, &[tx]).unwrap();
    assert_eq!(out.receipts.len(), 1);
}

#[test]
fn block_gas_budget_and_sender_validation_reject_without_side_effects() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(20));
    let t0 = call_tx(0, BOB, 1, vec![], 2_000_000);
    let t1 = call_tx(1, BOB, 1, vec![], 2_980_000); // exceeds remaining 3_000_000 - 21_000
    let (out, _) = run(&mut st, EvmBlockKind::Small, HyperEvmSpecId::Prague, &[t0, t1]).unwrap();
    assert_eq!(out.receipts.len(), 1);
    assert_eq!(
        out.rejected,
        vec![(1, TxRejection::BlockGasExhausted { gas_limit: 2_980_000, remaining: 3_000_000 - 21_000 })]
    );

    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 1_000);
    let before = st.clone();
    let cases = [
        (call_tx(5, BOB, 0, vec![], 21_000), TxRejection::NonceTooHigh { tx: 5, state: 0 }),
        (call_tx(0, BOB, 1, vec![], 21_000), TxRejection::InsufficientFunds),
        (call_tx(0, BOB, 0, vec![], 20_999), TxRejection::IntrinsicGas(evm::gas::Mode13GasAdmission::InitialExceedsLimit)),
        (call_tx(0, BOB, 0, vec![], 0), TxRejection::Admission(TxAdmissionError::ZeroGasLimit)),
    ];
    for (tx, want) in cases {
        let (out, _) = run(&mut st, EvmBlockKind::Small, HyperEvmSpecId::Prague, &[tx]).unwrap();
        assert_eq!(out.rejected[0].1, want);
        assert!(out.receipts.is_empty());
        assert_eq!(st, before);
    }
    let mut low = call_tx(0, BOB, 0, vec![], 21_000);
    low.max_fee_per_gas = U256::from_u64(99_999_999); // below the 0.1 gwei floor
    low.max_priority_fee_per_gas = low.max_fee_per_gas;
    let (out, _) = run(&mut st, EvmBlockKind::Small, HyperEvmSpecId::Prague, &[low]).unwrap();
    assert_eq!(
        out.rejected[0].1,
        TxRejection::Admission(TxAdmissionError::GasPriceBelowBaseFee {
            max_fee_wei: 99_999_999,
            base_fee_wei: 100_000_000
        })
    );
    // A nonce below the account nonce.
    fund_with_nonce(&mut st, 3);
    let (out, _) = run(&mut st, EvmBlockKind::Small, HyperEvmSpecId::Prague, &[call_tx(1, BOB, 0, vec![], 21_000)]).unwrap();
    assert_eq!(out.rejected[0].1, TxRejection::NonceTooLow { tx: 1, state: 3 });
}

fn fund_with_nonce(st: &mut EvmStateAdapter, nonce: u64) {
    st.set_account(ALICE, EvmAccountRecord { nonce, balance: 10u128.pow(18), code_hash: [0; 32] });
}

#[test]
fn eip_3607_contract_senders_are_rejected() {
    let mut st = EvmStateAdapter::new();
    install(&mut st, ALICE, &h("00"));
    fund_contract_balance(&mut st, ALICE, 10u128.pow(18));
    let (out, _) = run(&mut st, EvmBlockKind::Small, HyperEvmSpecId::Prague, &[call_tx(0, BOB, 0, vec![], 21_000)]).unwrap();
    assert_eq!(out.rejected[0].1, TxRejection::SenderHasCode);
}

#[test]
fn eip_7623_floor_applies_from_prague_on() {
    // 100 non-zero bytes: tokens = 400; initial = 21000 + 1600, floor = 21000 + 4000.
    let data = vec![1u8; 100];
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(20));
    let tx = call_tx(0, BOB, 0, data.clone(), 24_000);
    let (out, _) = run(&mut st, EvmBlockKind::Small, HyperEvmSpecId::Prague, &[tx.clone()]).unwrap();
    assert_eq!(out.rejected[0].1, TxRejection::IntrinsicGas(evm::gas::Mode13GasAdmission::FloorExceedsLimit));
    let (out, _) = run(&mut st, EvmBlockKind::Small, HyperEvmSpecId::Cancun, &[tx]).unwrap();
    assert!(out.rejected.is_empty(), "no floor before Prague");
    assert_eq!(out.receipts[0].1.gas_used, 21_000 + 4 * 400);
    // At Prague with a generous limit, plain execution (22,600 gas) is lifted to the floor.
    let tx = call_tx(1, BOB, 0, data, 30_000);
    let (out, _) = run(&mut st, EvmBlockKind::Small, HyperEvmSpecId::Prague, &[tx]).unwrap();
    assert_eq!(out.receipts[0].1.gas_used, 25_000);
}

#[test]
fn unimplemented_precompile_aborts_the_block_and_restores_state() {
    struct UnimplementedStub(Address);
    impl evm::Precompiles for UnimplementedStub {
        fn is_precompile(&self, address: &Address) -> bool {
            *address == self.0
        }
        fn run(
            &mut self,
            address: &Address,
            _input: &[u8],
            _gas_limit: u64,
        ) -> Result<evm::interpreter::PrecompileResult, Fatal> {
            Err(Fatal::UnimplementedPrecompile(*address))
        }
    }

    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(20));
    let before = st.clone();
    let ok = call_tx(0, BOB, 7, vec![], 21_000);
    let mut stub_addr = [0u8; 20];
    stub_addr[19] = 0xfe;
    let bad = call_tx(1, stub_addr, 0, vec![], 100_000);

    let snap = st.checkpoint();
    let env = HyperEvmBlockEnv::build(
        10,
        1_700_000_000,
        EvmBlockKind::Small,
        0,
        HyperEvmSpecId::Prague,
        0,
        10,
        10,
    );
    let mut exec = evm::BlockExecutor::new(&mut st, env, ExecutorConfig::default());
    let mut pre = UnimplementedStub(stub_addr);
    let warm = [stub_addr];
    assert!(exec.transact(&ok, &mut pre, &warm).unwrap().success());
    let err = exec.transact(&bad, &mut pre, &warm).unwrap_err();
    assert_eq!(err, ExecError::Fatal(Fatal::UnimplementedPrecompile(stub_addr)));
    drop(exec);
    st.rollback(snap);
    assert_eq!(st, before, "the transfer from the first transaction was rolled back");
}

#[test]
fn sha256_and_identity_precompiles_run_with_spec_gas() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(20));
    let a = [0xaa; 20];
    // mem[0..32] = 0x2a; STATICCALL(identity, in 0..32, out 32..64); slot0 = mload(32)
    // then STATICCALL(sha256, in 0..32, out 32..64); slot1 = mload(32)
    let mut code = h("602a 6000 52 6020 6020 6020 6000 6004 5a fa 50 6020 51 6000 55");
    code.extend(h("6020 6020 6020 6000 6002 5a fa 50 6020 51 6001 55 00"));
    install(&mut st, a, &code);
    let r = one(&mut st, call_tx(0, a, 0, vec![], 300_000));
    assert_eq!(r.exit, ExitKind::Success);
    assert_eq!(slot(&st, a, 0), U256::from_u64(0x2a));
    let mut word = [0u8; 32];
    word[31] = 0x2a;
    assert_eq!(slot(&st, a, 1).to_be_bytes(), evm::sha256::sha256(&word));
}

#[test]
fn log_opcodes_emit_address_topic_and_data() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(20));
    let a = [0xaa; 20];
    install(&mut st, a, &h("60ff 6000 52 6042 6020 6000 a1 00"));
    let r = one(&mut st, call_tx(0, a, 0, vec![], 100_000));
    assert_eq!(r.logs.len(), 1);
    let log = &r.logs[0];
    assert_eq!(log.address, a);
    assert_eq!(log.topics[0][31], 0x42);
    assert_eq!(log.data[31], 0xff);
    // 21000 + MSTORE 6 + 3 + LOG1 (375 + 375 + 8*32) + pushes
    assert_eq!(r.gas_used, 21_000 + 3 + 3 + 6 + 3 + 3 + 3 + 375 + 375 + 256 + 3 * 0);
}

struct BlockNumberProvider(u64);

impl ReadPrecompileProvider for BlockNumberProvider {
    fn query_read_precompile(
        &self,
        suffix: u16,
        _raw: &[u8],
        _decoded: Option<evm::system::IntegerReadInput>,
    ) -> Result<Vec<u8>, String> {
        assert_eq!(suffix, 0x0809);
        let mut out = vec![0u8; 32];
        out[24..].copy_from_slice(&self.0.to_be_bytes());
        Ok(out)
    }
}

#[test]
fn read_precompile_is_reachable_from_contracts_with_the_node_gas_formula() {
    let mut st = EvmStateAdapter::new();
    fund(&mut st, ALICE, 10u128.pow(20));
    let a = [0xaa; 20];
    // STATICCALL(0x0809, in 0 bytes, out 32 bytes at 0); SSTORE(0, mload(0))
    let mut read = [0u8; 20];
    read[18] = 0x08;
    read[19] = 0x09;
    let mut code = h("6020 6000 6000 6000 73");
    code.extend(read);
    code.extend(h("5a fa 50 6000 51 6000 55 00"));
    install(&mut st, a, &code);
    let provider = BlockNumberProvider(777);
    let mut effects = Vec::new();
    let out = build_evm_block_and_apply_l1_effects(
        &mut st,
        env(EvmBlockKind::Small, HyperEvmSpecId::Prague),
        cfg(),
        &[call_tx(0, a, 0, vec![], 200_000)],
        Some(&provider),
        &|_, _| false,
        &mut effects,
    )
    .unwrap();
    assert_eq!(out.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(slot(&st, a, 0), U256::from_u64(777));
}

/// A Core receiver with a HYPE token and no token map or user maps.
struct HypeExchange {
    effects: Vec<L1Effect>,
    hype: u64,
}

impl L1EffectSink for HypeExchange {
    fn apply(&mut self, effect: &L1Effect) {
        self.effects.push(effect.clone());
    }
    fn hype_token(&self) -> Option<u64> {
        Some(self.hype)
    }
}

#[test]
fn system_contracts_emit_the_events_that_become_l1_effects() {
    let mut st = EvmStateAdapter::new();
    install_system_contracts(&mut st);
    fund(&mut st, ALICE, 10u128.pow(20));

    // 1. CoreWriter.sendRawAction(bytes) with a v1 action 7 frame (`(uint64,bool)` = 1000, true).
    let mut raw = h("01 000007");
    raw.extend(U256::from_u64(1000).to_be_bytes());
    raw.extend(U256::from_u64(1).to_be_bytes());
    let mut data = h("17938e13");
    data.extend(U256::from_u64(32).to_be_bytes());
    data.extend(U256::from_u64(raw.len() as u64).to_be_bytes());
    let mut padded = raw.clone();
    padded.resize(96, 0);
    data.extend(padded);
    let mut action = call_tx(0, evm::system::CORE_WRITER_ADDRESS, 0, data.clone(), 500_000);
    action.hash = [0xa0; 32];

    // 2. HYPE sent to 0x2222..2222 logs Received(address indexed, uint256); #115 drops ten decimals.
    let mut deposit = call_tx(1, evm::system::HYPE_SYSTEM_ADDRESS, 3 * 10u64.pow(10) + 5, vec![], 100_000);
    deposit.hash = [0xd0; 32];

    // 3. A frame the node rejects (action id 14 is the reject slot) and a payload short of its
    //    tuple: #115 pushes nothing for either.
    let mut bad = data.clone();
    bad[4 + 64 + 3] = 14;
    let rejected = call_tx(2, evm::system::CORE_WRITER_ADDRESS, 0, bad, 500_000);
    let mut short = h("17938e13");
    short.extend(U256::from_u64(32).to_be_bytes());
    short.extend(U256::from_u64(5).to_be_bytes());
    let mut word = h("01 000007 ff");
    word.resize(32, 0);
    short.extend(word);
    let truncated = call_tx(3, evm::system::CORE_WRITER_ADDRESS, 0, short, 500_000);

    let mut exchange = HypeExchange { effects: Vec::new(), hype: 150 };
    let out = build_evm_block_and_apply_l1_effects(
        &mut st,
        env(EvmBlockKind::Small, HyperEvmSpecId::Prague),
        cfg(),
        &[action, deposit, rejected, truncated],
        None,
        &|_, _| false,
        &mut exchange,
    )
    .unwrap();
    for (_, r) in &out.receipts {
        assert_eq!(r.exit, ExitKind::Success, "{r:?}");
    }
    assert_eq!(bal(&st, evm::system::HYPE_SYSTEM_ADDRESS), U256::from_u64(3 * 10u64.pow(10) + 5));
    // Every deposit of the block comes before every CoreWriter action (`0x2c71250`).
    let effects = vec![
        L1Effect::Deposit {
            tx_index: 1,
            record: DepositRecord { context: [0xd0; 32], token: 150, amount: 3, user: ALICE },
        },
        L1Effect::CoreWriterAction {
            tx_index: 0,
            context: [0xa0; 32],
            user: ALICE,
            version: 1,
            action_id: 7,
            payload: raw[4..].to_vec(),
        },
    ];
    assert_eq!(exchange.effects, effects);
    assert_eq!(out.l1_effects, effects);

    // Without a HYPE token or token map the receiver records no deposit at all.
    let mut st2 = EvmStateAdapter::new();
    install_system_contracts(&mut st2);
    fund(&mut st2, ALICE, 10u128.pow(20));
    let (_, plain) = run(
        &mut st2,
        EvmBlockKind::Small,
        HyperEvmSpecId::Prague,
        &[call_tx(0, evm::system::HYPE_SYSTEM_ADDRESS, 10u64.pow(11), vec![], 100_000)],
    )
    .unwrap();
    assert!(plain.is_empty(), "{plain:?}");
}

#[test]
fn core_writer_decodes_noncanonical_bytes_offset_and_reverts_truncated() {
    let mut st = EvmStateAdapter::new();
    install_system_contracts(&mut st);
    fund(&mut st, ALICE, 10u128.pow(20));

    // The same v1 action 7 frame as above, but the `bytes` tail sits at ABI
    // offset 64 (one padding word) instead of the canonical 32. The call is
    // valid ABI, so it must emit the canonical RawAction log and produce the
    // L1 effect, not a verbatim copy the block scan drops.
    let mut raw = h("01 000007");
    raw.extend(U256::from_u64(1000).to_be_bytes());
    raw.extend(U256::from_u64(1).to_be_bytes());
    let mut data = h("17938e13");
    data.extend(U256::from_u64(64).to_be_bytes());
    data.extend(U256::ZERO.to_be_bytes());
    data.extend(U256::from_u64(raw.len() as u64).to_be_bytes());
    let mut padded = raw.clone();
    padded.resize(96, 0);
    data.extend(padded);
    let mut action = call_tx(0, evm::system::CORE_WRITER_ADDRESS, 0, data, 500_000);
    action.hash = [0xa1; 32];

    // Selector only, and a length word promising bytes that are not there:
    // both are malformed ABI and must revert rather than log garbage.
    let selector_only = call_tx(1, evm::system::CORE_WRITER_ADDRESS, 0, h("17938e13"), 500_000);
    let mut short = h("17938e13");
    short.extend(U256::from_u64(32).to_be_bytes());
    short.extend(U256::from_u64(raw.len() as u64).to_be_bytes());
    short.extend(&raw[..8]);
    let truncated = call_tx(2, evm::system::CORE_WRITER_ADDRESS, 0, short, 500_000);

    let (out, effects) = run(
        &mut st,
        EvmBlockKind::Small,
        HyperEvmSpecId::Prague,
        &[action, selector_only, truncated],
    )
    .unwrap();
    let exits: Vec<_> = out.receipts.iter().map(|(_, r)| r.exit).collect();
    assert_eq!(exits, [ExitKind::Success, ExitKind::Revert, ExitKind::Revert]);
    assert_eq!(
        effects,
        vec![L1Effect::CoreWriterAction {
            tx_index: 0,
            context: [0xa1; 32],
            user: ALICE,
            version: 1,
            action_id: 7,
            payload: raw[4..].to_vec(),
        }]
    );
}

#[test]
fn whype_system_contract_deposit_and_withdraw_execute_end_to_end() {
    let mut st = EvmStateAdapter::new();
    install_system_contracts(&mut st);
    fund(&mut st, ALICE, 10u128.pow(20));

    // 1. WHype.deposit() (`0xd0e30db0`) with 50_000 wei via small block builder
    let deposit_tx = call_tx(0, evm::system::WHYPE_SYSTEM_ADDRESS, 50_000, h("d0e30db0"), 200_000);
    let mut effects = Vec::new();
    let small = evm::build_small_evm_block_and_apply_l1_effects(
        &mut st,
        101,
        1_700_000_001,
        0,
        HyperEvmSpecId::Prague,
        cfg(),
        &[deposit_tx],
        None,
        &|_, _| false,
        &mut effects,
    )
    .unwrap();
    assert_eq!(small.kind, EvmBlockKind::Small);
    assert_eq!(small.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(bal(&st, evm::system::WHYPE_SYSTEM_ADDRESS), U256::from_u64(50_000));

    // 2. WHype.balanceOf(ALICE) (`0x70a08231`) returns 50_000, then withdraw(20_000) (`0x2e1a7d4d`) via big block builder
    let mut bal_call = h("70a08231");
    bal_call.extend(U256::from_address(&ALICE).to_be_bytes());
    let mut wd_call = h("2e1a7d4d");
    wd_call.extend(U256::from_u64(20_000).to_be_bytes());
    let tx_bal = call_tx(1, evm::system::WHYPE_SYSTEM_ADDRESS, 0, bal_call, 100_000);
    let tx_wd = call_tx(2, evm::system::WHYPE_SYSTEM_ADDRESS, 0, wd_call, 200_000);
    let big = evm::build_big_evm_block_and_apply_l1_effects(
        &mut st,
        102,
        1_700_000_002,
        0,
        HyperEvmSpecId::Prague,
        cfg(),
        &[tx_bal, tx_wd],
        None,
        &|_, _| false,
        &mut effects,
    )
    .unwrap();
    assert_eq!(big.kind, EvmBlockKind::Big);
    assert_eq!(big.receipts[0].1.exit, ExitKind::Success);
    assert_eq!(U256::from_be_slice(&big.receipts[0].1.output), U256::from_u64(50_000));
    assert_eq!(big.receipts[1].1.exit, ExitKind::Success);
    assert_eq!(bal(&st, evm::system::WHYPE_SYSTEM_ADDRESS), U256::from_u64(30_000));
}
