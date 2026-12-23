// Compile-time checks on the public model only. No captured input is executed.
use revm_database::{DbAccount, primitives::Address, state::AccountInfo};
use std::mem::{align_of, offset_of, size_of};
const _: () = {
    assert!(size_of::<Address>() == 20);
    assert!(size_of::<DbAccount>() == 136);
    assert!(size_of::<(Address, DbAccount)>() == 160);
    assert!(align_of::<(Address, DbAccount)>() == 8);
    assert!(offset_of!((Address, DbAccount), 1) == 24);
    assert!(offset_of!(DbAccount, storage) == 0);
    assert!(offset_of!(DbAccount, info) == 40);
    assert!(offset_of!(DbAccount, account_state) == 128);
    assert!(offset_of!(AccountInfo, code) == 72);
};
