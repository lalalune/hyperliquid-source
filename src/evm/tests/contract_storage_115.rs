//! #115 account commits (0x38c2a40) and system installs (0x434d2c0) reach
//! the same logical-prefix updater (0x3c28a90) under different conditions.
use evm::{
    install_system_contracts, keccak256,
    system::{HYPER_EVM_SYSTEM_CONTRACTS, WHYPE_SYSTEM_ADDRESS},
    system_contracts::system_contract_code,
    AccountChange, AccountInfo, EvmAccountRecord, EvmDatabaseCommit, EvmStateAdapter, StateChanges,
    KECCAK_EMPTY, U256,
};

fn commit_code(state: &mut EvmStateAdapter, hash: [u8; 32], code: Vec<u8>) {
    state
        .commit(StateChanges {
            accounts: vec![AccountChange {
                address: [1; 20],
                info: Some(AccountInfo {
                    balance: U256::from_u64(7),
                    nonce: 4,
                    code_hash: hash,
                }),
                clear_storage: false,
                storage: vec![],
                new_code: Some(code),
            }],
        })
        .unwrap();
}

#[test]
fn commit_skips_existing_code_even_when_bytes_differ() {
    let mut state = EvmStateAdapter::new();
    let code = vec![0x60, 0x01, 0];
    let hash = keccak256(&code);
    let prior = vec![0x60, 0x02, 0];
    state.insert_code(hash, prior.clone());
    let before = state.lt_hashes().contracts_hash.clone();
    commit_code(&mut state, hash, code);
    assert_eq!(state.code_at(&[1; 20]), Some(prior.as_slice()));
    assert_eq!(state.lt_hashes().contracts_hash, before);
}

#[test]
fn commit_omits_empty_code_and_normalizes_missing_keys() {
    let code = vec![0x60, 0x01, 0];
    let hash = keccak256(&code);
    let mut expected = EvmStateAdapter::new();
    commit_code(&mut expected, hash, code.clone());
    for key in [KECCAK_EMPTY, [0; 32]] {
        let mut state = EvmStateAdapter::new();
        commit_code(&mut state, key, vec![]);
        assert_eq!(state.account(&[1; 20]).unwrap().code_hash, [0; 32]);
        assert_eq!(state.contracts().count(), 0);
        assert_eq!(state.lt_hashes().contracts_hash, Default::default());

        commit_code(&mut state, key, code.clone());
        assert_eq!(state.account(&[1; 20]).unwrap().code_hash, hash);
        assert_eq!(state.code_at(&[1; 20]), Some(code.as_slice()));
        assert_eq!(state.lt_hashes(), expected.lt_hashes());
        assert_eq!(state.lt_hashes().contracts_hash.n_bytes, 32 + code.len() as u64);
    }
}

#[test]
fn install_repairs_only_changed_code_and_preserves_account_fields() {
    for spec in HYPER_EVM_SYSTEM_CONTRACTS {
        let code = system_contract_code(&spec.address).unwrap();
        let hash = keccak256(&code);
        let unrelated = keccak256(&[0]);
        let mut base = EvmStateAdapter::new();
        base.insert_code(unrelated, vec![0]);
        let account = EvmAccountRecord {
            nonce: 9,
            balance: 27,
            code_hash: hash,
        };
        base.set_account(spec.address, account);
        let mut expected = base.clone();
        install_system_contracts(&mut expected);
        let mut different = code.clone();
        *different.last_mut().unwrap() ^= 1;

        for prior in [different, vec![], code.clone()] {
            for old_hash in [hash, unrelated] {
                let mut state = base.clone();
                state.set_account(
                    spec.address,
                    EvmAccountRecord {
                        code_hash: old_hash,
                        ..account
                    },
                );
                state.insert_code(hash, prior.clone());
                if spec.address == WHYPE_SYSTEM_ADDRESS && prior == code && old_hash == hash {
                    // Model an already initialized token for the unchanged case.
                    for ((address, slot), value) in expected.storage() {
                        state.sstore(*address, *slot, *value);
                    }
                }
                install_system_contracts(&mut state);
                assert_eq!(state.account(&spec.address), Some(&account));
                assert_eq!(state.code_at(&spec.address), Some(code.as_slice()));
                assert_eq!(state.code_by_hash(&unrelated), Some(&[0][..]));
                assert_eq!(state.contracts().count(), 4);
                assert_eq!(state.lt_hashes(), expected.lt_hashes());
                install_system_contracts(&mut state);
                assert_eq!(state, expected);
            }
        }
    }
}

#[test]
fn wrapped_slots_survive_an_unchanged_install_but_reset_on_either_mismatch() {
    let address = WHYPE_SYSTEM_ADDRESS;
    let code = system_contract_code(&address).unwrap();
    let hash = keccak256(&code);
    let slot = |i| {
        let mut key = [0; 32];
        key[31] = i;
        key
    };
    let mut installed = EvmStateAdapter::new();
    install_system_contracts(&mut installed);
    installed.sstore(address, slot(3), [9; 32]);
    let mut name = [0; 32];
    name[..12].copy_from_slice(b"Wrapped HYPE");
    name[31] = 24;
    let mut symbol = [0; 32];
    symbol[..5].copy_from_slice(b"WHYPE");
    symbol[31] = 10;
    assert_eq!(installed.storage_peek(&address, &slot(0)), name);
    assert_eq!(installed.storage_peek(&address, &slot(1)), symbol);
    assert_eq!(installed.storage_peek(&address, &slot(2)), slot(18));
    for stored in [None, Some(vec![0]), Some(code.clone())] {
        for old_hash in [None, Some([0; 32]), Some(hash)] {
            let mut state = EvmStateAdapter::new();
            if let Some(old_hash) = old_hash {
                state.set_account(address, EvmAccountRecord { nonce: 0, balance: 0, code_hash: old_hash });
            }
            if let Some(bytes) = &stored {
                state.insert_code(hash, bytes.clone());
            }
            state.sstore(address, slot(0), [7; 32]);
            // Slot 1 is absent. Both its absence and the two modified slots must survive a no-op.
            state.sstore(address, slot(2), [8; 32]);
            state.sstore(address, slot(3), [9; 32]);
            install_system_contracts(&mut state);
            if stored.as_ref() == Some(&code) && old_hash == Some(hash) {
                assert_eq!(state.storage_peek(&address, &slot(0)), [7; 32]);
                assert_eq!(state.storage_peek(&address, &slot(1)), [0; 32]);
                assert_eq!(state.storage_peek(&address, &slot(2)), [8; 32]);
                assert_eq!(state.storage_peek(&address, &slot(3)), [9; 32]);
            } else {
                assert_eq!(state.lt_hashes(), installed.lt_hashes());
                assert_eq!(state, installed);
            }
            let before = state.clone();
            install_system_contracts(&mut state);
            assert_eq!(state, before);
        }
    }
}
