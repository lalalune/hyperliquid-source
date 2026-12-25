//! EVM state: only the account lookup's boundary is modelled (0x434d930 in the node). Public, so it is called through the GOT.
use std::hint::black_box;

pub const KECCAK_EMPTY: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];
#[repr(C)]
pub struct Evm(pub [u64; 8]);
/// Account view; an account without code has no code hash.
pub struct Account { pub balance: [u64; 4], pub nonce: u64, pub code_hash: Option<[u8; 32]> }

#[inline(never)]
pub fn account(evm: &Evm, address: &[u8; 20]) -> Account {
    let hash = black_box([address[0]; 32]);
    Account { balance: black_box([evm.0[0]; 4]), nonce: black_box(1), code_hash: if black_box(evm.0[1]) == 0 { None } else { Some(hash) } }
}
