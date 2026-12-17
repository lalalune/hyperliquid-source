use std::hint::black_box;
use evm_identity_batch_8::{
    call_cache_storage_5be3340, evm_basic_ref_43c8f80, evm_code_by_hash_43c8ec0,
    evm_load_code_433c5d0, evm_next_base_fee_42131e0, keep_second_lock,
    AccountInfo, AccountsTable, ContractsTable, EvmDb, Header, ParentEnum,
};

fn main() {
    let e = black_box(ParentEnum::Reth115(Header {
        gas_used: 1,
        _mid: [0; 0x218],
        gas_limit: 2,
        base_fee: 3,
    }));
    black_box(evm_next_base_fee_42131e0(&e));
    let db = black_box(EvmDb {
        _pad0: [0; 0x20],
        accounts: AccountsTable(0),
        _pad1: [0; 0x907],
        contracts: ContractsTable(0),
    });
    black_box(evm_code_by_hash_43c8ec0(&db, &black_box([0u8; 32])));
    let _ = black_box(evm_basic_ref_43c8f80(&db, &black_box([0u8; 20])));
    let mut info = black_box(AccountInfo {
        _head: [0; 0x48],
        code_hash: [0; 32],
        _mid: [0; 8],
        code: None,
    });
    let dbref: &EvmDb = &db;
    evm_load_code_433c5d0(&mut info, &dbref);
    black_box(&info);
    black_box(keep_second_lock());
    let _ = black_box(call_cache_storage_5be3340(
        std::ptr::null(),
        std::ptr::null(),
        &black_box([0u64; 4]),
    ));
}
