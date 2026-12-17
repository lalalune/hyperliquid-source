//! Node #115 read precompiles that take one ABI-encoded address:
//! `0x0803` (`0x38df640`), `0x0805` (`0x38e7c90`) and `0x0810` (`0x38e3cf0`).
//! Compiled evidence: `research/work-items/RE-011-node115-evm-identity-batch-2`.

use crate::precompiles::{
    read_precompile_preflight_gas, read_precompile_total_gas, ReadPrecompileOutput,
};

/// Decode the tuple `(address)`. Bytes after the first word are ignored.
fn decode_address(input: &[u8]) -> Option<[u8; 20]> {
    let word = input.first_chunk::<32>()?;
    if word[..12] != [0; 12] {
        return None;
    }
    word.last_chunk().copied()
}

/// Shared reader: input gas, decode, read, then total gas. State is not read
/// when the input is out of gas or malformed, but is read before the output check.
fn address_read<const N: usize>(
    input: &[u8],
    gas_limit: u64,
    read: impl FnOnce([u8; 20]) -> [u64; N],
) -> ReadPrecompileOutput {
    if !matches!(read_precompile_preflight_gas(input.len()), Some(gas) if gas <= gas_limit) {
        return ReadPrecompileOutput::OutOfGas;
    }
    let Some(user) = decode_address(input) else {
        return ReadPrecompileOutput::Error("Invalid input".into());
    };
    let mut bytes = Vec::with_capacity(32 * N);
    for value in read(user) {
        bytes.extend_from_slice(&[0; 24]);
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    match read_precompile_total_gas(input.len(), bytes.len()) {
        Some(gas_used) if gas_used <= gas_limit => ReadPrecompileOutput::Ok { gas_used, bytes },
        _ => ReadPrecompileOutput::OutOfGas,
    }
}

/// `0x0803`: one `u64` from the first DEX.
///
/// # Panics
/// Panics when `dexes` is empty, like the node's unwrap at
/// `l1/src/dex_registry/clearinghouses.rs:11:29`.
pub fn execute_withdrawable_precompile<D>(
    input: &[u8],
    gas_limit: u64,
    dexes: &[D],
    withdrawable: impl FnOnce(&D, &[u8; 20]) -> u64,
) -> ReadPrecompileOutput {
    address_read(input, gas_limit, |user| {
        let dex = dexes.first().expect("the node unwraps the first DEX");
        [withdrawable(dex, &user)]
    })
}

/// `0x0805`: the four words of the delegator summary, in order.
pub fn execute_delegator_summary_precompile(
    input: &[u8],
    gas_limit: u64,
    summary: impl FnOnce(&[u8; 20]) -> [u64; 4],
) -> ReadPrecompileOutput {
    address_read(input, gas_limit, |user| summary(&user))
}

/// `0x0810`: whether the users map holds the address.
pub fn execute_core_user_exists_precompile(
    input: &[u8],
    gas_limit: u64,
    exists: impl FnOnce(&[u8; 20]) -> bool,
) -> ReadPrecompileOutput {
    address_read(input, gas_limit, |user| [u64::from(exists(&user))])
}

#[cfg(test)]
mod tests {
    use super::*;
    use ReadPrecompileOutput::{Error, Ok as Output, OutOfGas};

    const USER: [u8; 20] = [7; 20];

    fn input() -> Vec<u8> {
        [&[0; 12][..], &USER].concat()
    }
    fn word(value: u64) -> Vec<u8> {
        [&[0; 24][..], &value.to_be_bytes()].concat()
    }

    #[test]
    fn encodes_each_result() {
        let ok = |gas_used, bytes| Output { gas_used, bytes };
        assert_eq!(
            execute_core_user_exists_precompile(&input(), 3112, |u| *u == USER),
            ok(3112, word(1))
        );
        assert_eq!(
            execute_withdrawable_precompile(&input(), 3112, &[5u64, 9], |d, u| d + u64::from(u[0])),
            ok(3112, word(12))
        );
        let words = [1, 2, 3, u64::MAX];
        assert_eq!(
            execute_delegator_summary_precompile(&input(), 6280, |_| words),
            ok(6280, words.map(word).concat())
        );
    }

    #[test]
    fn checks_gas_around_the_read() {
        let mut reads = 0;
        let mut run = |input: &[u8], gas| {
            execute_core_user_exists_precompile(input, gas, |_| {
                reads += 1;
                true
            })
        };
        assert_eq!(run(&input(), 2055), OutOfGas);
        assert_eq!(run(&[0; 2001], u64::MAX), OutOfGas);
        assert_eq!(run(&input(), 2056), OutOfGas);
        assert_eq!(run(&input(), 3111), OutOfGas);
        assert_eq!(reads, 2);
    }

    #[test]
    fn rejects_malformed_addresses_without_reading() {
        let run = |input: &[u8]| {
            execute_core_user_exists_precompile(input, u64::MAX, |_| panic!("state was read"))
        };
        assert_eq!(run(&[]), Error("Invalid input".into()));
        assert_eq!(run(&input()[..31]), Error("Invalid input".into()));
        for at in 0..12 {
            let mut bad = input();
            bad[at] = 1;
            assert_eq!(run(&bad), Error("Invalid input".into()));
        }
        // Input gas is checked before decoding.
        assert_eq!(
            execute_core_user_exists_precompile(&[], 999, |_| true),
            OutOfGas
        );
    }

    #[test]
    fn charges_for_ignored_trailing_bytes() {
        let long = [input(), vec![0xff; 8]].concat();
        assert_eq!(
            execute_core_user_exists_precompile(&long, u64::MAX, |u| *u != USER),
            Output {
                gas_used: 1000 + 33 * 72,
                bytes: word(0)
            }
        );
    }

    #[test]
    #[should_panic(expected = "first DEX")]
    fn empty_dex_list_panics() {
        execute_withdrawable_precompile(&input(), u64::MAX, &[] as &[u64], |_, _| 0);
    }
}
