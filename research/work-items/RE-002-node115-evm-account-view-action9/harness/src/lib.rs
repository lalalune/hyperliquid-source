//! Two EVM functions of node #115: the account view 0x434d930 and the CoreWriter action 9 admission 0x38bee80.
mod action9;
pub use action9::action9_admits;
use engine::{account, Account, Address, State, Word};

/// Hash of empty code (0x4585a0 in the target).
const EMPTY: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53,
    0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

#[repr(C)]
#[derive(Default)]
pub struct View {
    nonce: u64,
    balance: Word,
    code: Option<[u8; 32]>,
}

/// Nonce, balance and code hash of an account. An account without code has no hash.
#[unsafe(no_mangle)]
pub fn account_view(s: &State, who: &Address) -> View {
    account(&s.1, who)
        .map(|Account { nonce, balance, hash }| View {
            nonce,
            balance,
            code: if hash == EMPTY { None } else { Some(hash) },
        })
        .unwrap_or_default()
}
