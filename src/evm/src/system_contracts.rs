//! The three HyperEVM system contracts' runtime bytecode, extracted verbatim from node #115
//! (`artifacts/node/115/hl-node`, SHA-256 `a6e2897c...b5301`) and installed by `0x434bda0`.
//!
//! | Contract     | Address     | ELF VA     | Length | SHA-256 (verified in tests)  |
//! |--------------|-------------|------------|-------:|------------------------------|
//! | `CoreWriter` | `0x33..33`  | `0x7a08f9` |    544 | `fd053fae...dac83`           |
//! | `HypeSystem` | `0x22..22`  | `0x7a0b31` |    122 | `89c9f51d...f816a`           |
//! | `WHype`      | `0x55..55`  | `0x7a0be5` |  2,041 | `f7d3c155...81d6b`           |
//!
//! The bytes live in `system_code/*.bin`; `tests::bytecode_digests_match_node_115` checks each
//! against the digest recovered from the node, so a corrupted copy cannot pass.

use crate::fork_state::{EvmAccountRecord, EvmStateAdapter};
use crate::keccak256;
use crate::system::{
    SystemContractSpec, CORE_WRITER_ADDRESS, HYPER_EVM_SYSTEM_CONTRACTS, HYPE_SYSTEM_ADDRESS,
    WHYPE_SYSTEM_ADDRESS,
};

pub const CORE_WRITER_CODE: &[u8] = include_bytes!("system_code/core_writer.bin");
pub const HYPE_SYSTEM_CODE: &[u8] = include_bytes!("system_code/hype_system.bin");
pub const WHYPE_CODE: &[u8] = include_bytes!("system_code/whype.bin");

/// Runtime bytecode for a system contract address.
pub fn system_contract_code(address: &[u8; 20]) -> Option<&'static [u8]> {
    if *address == CORE_WRITER_ADDRESS {
        Some(CORE_WRITER_CODE)
    } else if *address == HYPE_SYSTEM_ADDRESS {
        Some(HYPE_SYSTEM_CODE)
    } else if *address == WHYPE_SYSTEM_ADDRESS {
        Some(WHYPE_CODE)
    } else {
        None
    }
}

/// Install the real runtime bytecode (keyed by `keccak256`, as the EVM requires) at the three
/// system addresses, with nonce `1` and any existing balance preserved.
///
/// This supersedes [`EvmStateAdapter::install_system_contract_markers`], which records only
/// the SHA-256 of the code. Nothing else about the contracts' initial storage is known from
/// the binary, so none is written.
pub fn install_system_contracts(state: &mut EvmStateAdapter) {
    for spec in HYPER_EVM_SYSTEM_CONTRACTS {
        install_one(state, &spec);
    }
}

fn install_one(state: &mut EvmStateAdapter, spec: &SystemContractSpec) {
    let code = system_contract_code(&spec.address).expect("every spec has embedded code");
    debug_assert_eq!(code.len(), spec.bytecode_len);
    let hash = keccak256(code);
    let balance = state.account(&spec.address).map_or(0, |a| a.balance);
    state.insert_code(hash, code.to_vec());
    state.set_account(spec.address, EvmAccountRecord { nonce: 1, balance, code_hash: hash });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::sha256;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn bytecode_digests_match_node_115() {
        for spec in HYPER_EVM_SYSTEM_CONTRACTS {
            let code = system_contract_code(&spec.address).unwrap();
            assert_eq!(code.len(), spec.bytecode_len, "{}", spec.name);
            assert_eq!(hex(&sha256(code)), spec.bytecode_sha256_hex, "{}", spec.name);
        }
    }

    #[test]
    fn install_is_idempotent_and_preserves_balance() {
        let mut st = EvmStateAdapter::new();
        st.set_account(
            HYPE_SYSTEM_ADDRESS,
            EvmAccountRecord { nonce: 0, balance: 77, code_hash: [0; 32] },
        );
        install_system_contracts(&mut st);
        let once = st.clone();
        install_system_contracts(&mut st);
        assert_eq!(st, once);
        let a = st.account(&HYPE_SYSTEM_ADDRESS).unwrap();
        assert_eq!((a.nonce, a.balance), (1, 77));
        assert_eq!(st.code_at(&CORE_WRITER_ADDRESS), Some(CORE_WRITER_CODE));
        assert_eq!(st.code_at(&WHYPE_SYSTEM_ADDRESS), Some(WHYPE_CODE));
    }
}
