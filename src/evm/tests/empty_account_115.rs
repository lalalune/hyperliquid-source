//! #115 at 0x38c2a40 returns the normalized account to 0x38c3240.
//! The empty result erases its prefix and bypasses pending slot writes.
use evm::{
    keccak256, AccountChange, AccountInfo, EvmAccountRecord, EvmDatabase, EvmDatabaseCommit,
    EvmStateAdapter, StateChanges, KECCAK_EMPTY, U256,
};

const WHO: [u8; 20] = [0x37; 20];

fn change(info: AccountInfo, clear_storage: bool, new_code: Option<Vec<u8>>) -> StateChanges {
    StateChanges {
        accounts: vec![AccountChange {
            address: WHO,
            info: Some(info),
            clear_storage,
            storage: vec![(U256::from_u64(7), U256::from_u64(11))],
            new_code,
        }],
    }
}

#[test]
fn empty_result_erases_only_its_prefix_and_skips_all_slot_writes() {
    let mut neighbor = WHO;
    neighbor[19] += 1;
    let mut expected = EvmStateAdapter::new();
    let code = vec![0x60, 0x01, 0];
    let key = keccak256(&code);
    expected.set_contract(neighbor, key, code);
    expected.sstore(neighbor, [0; 32], [0x22; 32]);
    expected.sstore(neighbor, [0xff; 32], [0x11; 32]);
    expected.end_transaction();
    for hash in [[0; 32], KECCAK_EMPTY] {
        for with_record in [false, true] {
            for clear in [false, true] {
                for code in [None, Some(vec![])] {
                    let mut state = expected.clone();
                    if with_record {
                        state.set_account(
                            WHO,
                            EvmAccountRecord {
                                nonce: 1,
                                balance: 2,
                                code_hash: key,
                            },
                        );
                    }
                    state.sstore(WHO, [0; 32], [3; 32]);
                    state.sstore(WHO, [0xff; 32], [4; 32]);
                    state.end_transaction();
                    let empty = AccountInfo {
                        code_hash: hash,
                        ..AccountInfo::empty()
                    };
                    let transition = change(empty, clear, code);
                    state.commit(transition.clone()).unwrap();
                    assert!(state.account(&WHO).is_none());
                    assert_eq!(state.lt_hashes(), expected.lt_hashes());
                    assert_eq!(state, expected);
                    state.commit(transition).unwrap();
                    assert_eq!(state, expected);
                }
            }
        }
    }
}

#[test]
fn any_nonempty_field_keeps_the_result_and_allows_slot_writes() {
    let supplied = [0x51; 32];
    for info in [
        AccountInfo {
            nonce: 1,
            ..AccountInfo::empty()
        },
        AccountInfo {
            balance: U256::from_u128(1 << 127),
            ..AccountInfo::empty()
        },
        AccountInfo {
            code_hash: supplied,
            ..AccountInfo::empty()
        },
    ] {
        let mut state = EvmStateAdapter::new();
        state
            .commit(change(info.clone(), false, Some(vec![])))
            .unwrap();
        assert_eq!(state.basic(&WHO), Some(info));
        assert_eq!(state.contracts().count(), 0);
        assert_eq!(
            EvmDatabase::storage(&state, &WHO, &U256::from_u64(7)),
            U256::from_u64(11)
        );
        assert_eq!(state.lt_hashes().accounts_hash.n_bytes, 92);
        assert_eq!(state.lt_hashes().storage_hash.n_bytes, 84);
    }
}

#[test]
fn nonempty_code_resolves_the_key_before_the_emptiness_check() {
    let code = vec![0x60, 0x01, 0];
    for input in [KECCAK_EMPTY, [0; 32], [0x51; 32]] {
        let mut state = EvmStateAdapter::new();
        let key = if input == [0x51; 32] {
            input
        } else {
            keccak256(&code)
        };
        let info = AccountInfo {
            code_hash: input,
            ..AccountInfo::empty()
        };
        state
            .commit(change(info, false, Some(code.clone())))
            .unwrap();
        assert_eq!(state.account(&WHO).unwrap().code_hash, key);
        assert_eq!(state.code_by_hash(&key), Some(code.as_slice()));
        assert_eq!(state.contracts().count(), 1);
        assert_eq!(
            EvmDatabase::storage(&state, &WHO, &U256::from_u64(7)),
            U256::from_u64(11)
        );
    }
}
