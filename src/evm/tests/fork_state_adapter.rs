use evm::{
    clamp_base_fee_wei, dispatch_read_precompile, EvmAccountRecord, EvmBlockKind, EvmDbKeyspace,
    EvmStateAdapter, HyperEvmBlockEnv, HyperEvmSpecId, ReadPrecompileOutput,
    ReadPrecompileProvider, TxAdmissionError, BIG_BLOCK_GAS_LIMIT, CORE_WRITER_ADDRESS,
    CORE_WRITER_JUMP_TABLE_TARGETS, EVM_DB_ACCOUNTS_SELECTOR, EVM_DB_CONTRACTS_SELECTOR,
    EVM_DB_STORAGE_SELECTOR, HYPER_EVM_HARDFORK_NAMES, HYPE_SYSTEM_ADDRESS, MIN_BASE_FEE_WEI,
    OSAKA_TX_GAS_LIMIT_CAP, READ_PRECOMPILE_MAX_INPUT_LEN, SMALL_BLOCK_GAS_LIMIT,
    WHYPE_SYSTEM_ADDRESS,
};
use evm::system::IntegerReadInput;

struct MockReadProvider;

impl ReadPrecompileProvider for MockReadProvider {
    fn query_read_precompile(
        &self,
        suffix: u16,
        _raw_input: &[u8],
        decoded_integer: Option<IntegerReadInput>,
    ) -> Result<Vec<u8>, String> {
        match suffix {
            0x0809 => {
                let mut out = vec![0u8; 32];
                out[24..32].copy_from_slice(&123_456u64.to_be_bytes());
                Ok(out)
            }
            0x0807 => {
                // SingleWordUint -> 32-byte fixed output
                let Some(IntegerReadInput::Index(idx)) = decoded_integer else {
                    return Err("missing index".into());
                };
                let mut out = vec![0u8; 32];
                out[28..32].copy_from_slice(&idx.to_be_bytes());
                Ok(out)
            }
            0x0801 => {
                // AddressAndUint -> 96-byte fixed output
                let Some(IntegerReadInput::AddressAndValue(addr, val)) = decoded_integer else {
                    return Err("missing address+val".into());
                };
                let mut out = vec![0u8; 96];
                out[12..32].copy_from_slice(&addr);
                out[56..64].copy_from_slice(&val.to_be_bytes());
                Ok(out)
            }
            0x0800 => Ok(vec![0u8; 16]), // intentionally wrong length (expected 160) for negative test
            _ => Err(format!("unhandled 0x{suffix:04x}")),
        }
    }
}

#[test]
fn revm_hardfork_spec_osaka_gas_cap_and_base_fee_floor() {
    assert_eq!(
        HYPER_EVM_HARDFORK_NAMES,
        ["Paris", "Cancun", "Prague", "Osaka", "Amsterdam"]
    );
    assert!(!HyperEvmSpecId::Paris.has_cancun_features());
    assert!(HyperEvmSpecId::Cancun.has_cancun_features());
    assert!(HyperEvmSpecId::Prague.has_cancun_features());
    assert!(HyperEvmSpecId::Osaka.has_cancun_features());
    assert!(HyperEvmSpecId::Amsterdam.has_cancun_features());

    assert_eq!(HyperEvmSpecId::Cancun.tx_gas_limit_cap(), None);
    assert_eq!(HyperEvmSpecId::Prague.tx_gas_limit_cap(), None);
    assert_eq!(
        HyperEvmSpecId::Osaka.tx_gas_limit_cap(),
        Some(OSAKA_TX_GAS_LIMIT_CAP)
    );
    assert_eq!(OSAKA_TX_GAS_LIMIT_CAP, 16_777_216);

    // Exact 0.1 gwei base fee floor (0x433e5d0: cmp $0x5f5e101, %rax)
    assert_eq!(clamp_base_fee_wei(0), MIN_BASE_FEE_WEI);
    assert_eq!(clamp_base_fee_wei(MIN_BASE_FEE_WEI - 1), MIN_BASE_FEE_WEI);
    assert_eq!(clamp_base_fee_wei(MIN_BASE_FEE_WEI), MIN_BASE_FEE_WEI);
    assert_eq!(
        clamp_base_fee_wei(MIN_BASE_FEE_WEI + 1),
        MIN_BASE_FEE_WEI + 1
    );

    // Big block under Osaka still caps single tx at 16,777,216 even though block limit is 30,000,000
    let big_osaka = HyperEvmBlockEnv::build(
        100,
        1_700_000_000,
        EvmBlockKind::Big,
        50_000_000, // below floor -> clamped to 100_000_000
        HyperEvmSpecId::Osaka,
        1,
        10,
        11,
    );
    assert_eq!(big_osaka.block_gas_limit, BIG_BLOCK_GAS_LIMIT);
    assert_eq!(big_osaka.base_fee_wei, MIN_BASE_FEE_WEI);
    assert!(big_osaka.scaled_precompiles_active);
    assert_eq!(big_osaka.admit_tx(0, MIN_BASE_FEE_WEI), Err(TxAdmissionError::ZeroGasLimit));
    assert_eq!(
        big_osaka.admit_tx(OSAKA_TX_GAS_LIMIT_CAP, MIN_BASE_FEE_WEI),
        Ok(())
    );
    assert_eq!(
        big_osaka.admit_tx(OSAKA_TX_GAS_LIMIT_CAP + 1, MIN_BASE_FEE_WEI),
        Err(TxAdmissionError::ExceedsOsakaTxGasCap {
            gas_limit: OSAKA_TX_GAS_LIMIT_CAP + 1,
            tx_gas_cap: OSAKA_TX_GAS_LIMIT_CAP,
        })
    );
    assert_eq!(
        big_osaka.admit_tx(21_000, MIN_BASE_FEE_WEI - 1),
        Err(TxAdmissionError::GasPriceBelowBaseFee {
            max_fee_wei: MIN_BASE_FEE_WEI - 1,
            base_fee_wei: MIN_BASE_FEE_WEI,
        })
    );

    // Pre-Osaka big block admits up to full 30M block gas limit; small block caps at 3M
    let big_prague = HyperEvmBlockEnv::build(
        99,
        1_700_000_000,
        EvmBlockKind::Big,
        200_000_000,
        HyperEvmSpecId::Prague,
        0,
        100,
        1,
    );
    assert!(!big_prague.scaled_precompiles_active);
    assert_eq!(big_prague.admit_tx(BIG_BLOCK_GAS_LIMIT, 200_000_000), Ok(()));
    assert_eq!(
        big_prague.admit_tx(BIG_BLOCK_GAS_LIMIT + 1, 200_000_000),
        Err(TxAdmissionError::ExceedsBlockGasLimit {
            gas_limit: BIG_BLOCK_GAS_LIMIT + 1,
            block_gas_limit: BIG_BLOCK_GAS_LIMIT,
        })
    );

    let small_osaka = HyperEvmBlockEnv::build(
        101,
        1_700_000_001,
        EvmBlockKind::Small,
        MIN_BASE_FEE_WEI,
        HyperEvmSpecId::Osaka,
        1,
        5,
        10,
    );
    assert_eq!(small_osaka.block_gas_limit, SMALL_BLOCK_GAS_LIMIT);
    assert!(!small_osaka.scaled_precompiles_active);
    assert_eq!(
        small_osaka.admit_tx(SMALL_BLOCK_GAS_LIMIT + 1, MIN_BASE_FEE_WEI),
        Err(TxAdmissionError::ExceedsBlockGasLimit {
            gas_limit: SMALL_BLOCK_GAS_LIMIT + 1,
            block_gas_limit: SMALL_BLOCK_GAS_LIMIT,
        })
    );
}

#[test]
fn evm_state_adapter_keyspaces_system_contracts_and_rollback() {
    assert_eq!(EvmDbKeyspace::Accounts.selector(), EVM_DB_ACCOUNTS_SELECTOR);
    assert_eq!(EvmDbKeyspace::Contracts.selector(), EVM_DB_CONTRACTS_SELECTOR);
    assert_eq!(EvmDbKeyspace::Storage.selector(), EVM_DB_STORAGE_SELECTOR);

    let mut adapter = EvmStateAdapter::new();
    adapter.install_system_contract_markers();
    assert_eq!(adapter.account_count(), 3);
    assert!(adapter.account(&CORE_WRITER_ADDRESS).is_some());
    assert!(adapter.account(&HYPE_SYSTEM_ADDRESS).is_some());
    assert!(adapter.account(&WHYPE_SYSTEM_ADDRESS).is_some());

    let user = [0xab; 20];
    let slot = [0x01; 32];
    let val1 = [0x77; 32];
    let val2 = [0x88; 32];
    adapter.set_account(
        user,
        EvmAccountRecord {
            nonce: 3,
            balance: 1_000_000,
            code_hash: [0u8; 32],
        },
    );
    adapter.set_contract(user, [0xcc; 32], vec![0x60, 0x00, 0xf3]);
    assert_eq!(adapter.code_at(&user), Some(&[0x60, 0x00, 0xf3][..]));

    // Cold -> warm SLOAD boundary
    assert_eq!(adapter.sload(user, slot), ([0u8; 32], false));
    assert_eq!(adapter.sload(user, slot), ([0u8; 32], true));
    adapter.sstore(user, slot, val1);
    assert_eq!(adapter.storage_peek(&user, &slot), val1);

    // Checkpoint & rollback restores persistent storage, transient storage, and warm set
    let cp = adapter.checkpoint();
    adapter.sstore(user, slot, val2);
    adapter.tstore(user, slot, val2);
    assert_eq!(adapter.storage_peek(&user, &slot), val2);
    assert_eq!(adapter.tload(&user, &slot), val2);
    adapter.rollback(cp);
    assert_eq!(adapter.storage_peek(&user, &slot), val1);
    assert_eq!(adapter.tload(&user, &slot), [0u8; 32]);

    // Clearing slot to zero deletes sparse entry; end_transaction clears transient & warm set
    adapter.tstore(user, slot, val1);
    adapter.end_transaction();
    assert_eq!(adapter.tload(&user, &slot), [0u8; 32]);
    assert_eq!(adapter.sload(user, slot), (val1, false));
    adapter.sstore(user, slot, [0u8; 32]);
    assert_eq!(adapter.storage_count(), 0);

    // DB key validation enforces exact suffix lengths (20 / 32 / 52)
    assert!(EvmStateAdapter::encode_db_key(EvmDbKeyspace::Accounts, &[0u8; 19]).is_none());
    assert_eq!(
        EvmStateAdapter::encode_db_key(EvmDbKeyspace::Accounts, &[0x11; 20])
            .unwrap()
            .len(),
        22
    );
    assert!(EvmStateAdapter::encode_db_key(EvmDbKeyspace::Contracts, &[0u8; 31]).is_none());
    assert!(EvmStateAdapter::encode_db_key(EvmDbKeyspace::Storage, &[0u8; 51]).is_none());

    let mut be_slot = [0u8; 32];
    be_slot[0..8].copy_from_slice(&0x1111_2222_3333_4444u64.to_be_bytes());
    be_slot[24..32].copy_from_slice(&0xaaaa_bbbb_cccc_ddddu64.to_be_bytes());
    let es_key = EvmStateAdapter::encode_storage_db_key(&user, &be_slot);
    assert_eq!(&es_key[0..2], b"Es");
    assert_eq!(&es_key[2..22], &user);
    assert_eq!(&es_key[22..30], &be_slot[24..32]);
    assert_eq!(&es_key[46..54], &be_slot[0..8]);
}

#[test]
fn read_precompile_dispatcher_enforces_gas_abi_and_output_length_bounds() {
    let provider = MockReadProvider;

    // 0x0809 L1BlockNumber happy path: 0-byte input, 32-byte output -> 1000 + 33*32 = 2056 gas
    let ok_blk = dispatch_read_precompile(0x0809, &[], 2056, &provider);
    assert!(matches!(
        ok_blk,
        ReadPrecompileOutput::Ok { gas_used: 2056, ref bytes } if bytes.len() == 32 && bytes[31] == (123_456u64 & 0xff) as u8
    ));
    // 1 gas short -> OutOfGas
    assert_eq!(
        dispatch_read_precompile(0x0809, &[], 2055, &provider),
        ReadPrecompileOutput::OutOfGas
    );
    // Input > 2000 bytes -> OutOfGas before provider call
    assert_eq!(
        dispatch_read_precompile(0x0809, &vec![0u8; READ_PRECOMPILE_MAX_INPUT_LEN + 1], u64::MAX, &provider),
        ReadPrecompileOutput::OutOfGas
    );

    // 0x0807 SingleWordUint: truncated & non-canonical padding rejected
    assert!(matches!(
        dispatch_read_precompile(0x0807, &[0u8; 31], 10_000, &provider),
        ReadPrecompileOutput::Error(_)
    ));
    let mut bad_pad = [0u8; 32];
    bad_pad[0] = 1; // non-zero padding in upper 28 bytes
    assert!(matches!(
        dispatch_read_precompile(0x0807, &bad_pad, 10_000, &provider),
        ReadPrecompileOutput::Error(_)
    ));
    let mut good_word = [0u8; 32];
    good_word[28..32].copy_from_slice(&42u32.to_be_bytes());
    assert_eq!(
        dispatch_read_precompile(0x0807, &good_word, 10_000, &provider),
        ReadPrecompileOutput::Ok {
            gas_used: 1000 + 33 * (32 + 32),
            bytes: good_word.to_vec(),
        }
    );

    // 0x0801 AddressAndUint: 64B input, 96B output -> 1000 + 33 * 160 = 6280 gas
    let mut in64 = [0u8; 64];
    in64[12..32].copy_from_slice(&[0x55; 20]);
    in64[56..64].copy_from_slice(&999u64.to_be_bytes());
    let ok_0801 = dispatch_read_precompile(0x0801, &in64, 6280, &provider);
    assert!(matches!(
        ok_0801,
        ReadPrecompileOutput::Ok { gas_used: 6280, ref bytes } if bytes.len() == 96
    ));
    assert_eq!(
        dispatch_read_precompile(0x0801, &in64, 6279, &provider),
        ReadPrecompileOutput::OutOfGas
    );

    // Fixed-output mismatch caught as UnexpectedError
    assert!(matches!(
        dispatch_read_precompile(0x0800, &[0; 64], 100_000, &provider),
        ReadPrecompileOutput::UnexpectedError(_)
    ));

    // Unknown precompile suffix rejected
    assert!(matches!(
        dispatch_read_precompile(0x0815, &[], 100_000, &provider),
        ReadPrecompileOutput::Error(_)
    ));

    // CoreWriter jump table records all 17 slots with slot 14 pointing to rejection VA 0x38c0323
    assert_eq!(CORE_WRITER_JUMP_TABLE_TARGETS.len(), 17);
    assert_eq!(CORE_WRITER_JUMP_TABLE_TARGETS[13], (14, 0x38c0323));
}
