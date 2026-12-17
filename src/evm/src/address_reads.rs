//! Node #115 read precompiles that take one ABI-encoded address:
//! `0x0803` (`0x38df640`), `0x0805` (`0x38e7c90`) and `0x0810` (`0x38e3cf0`).
//! Compiled evidence: `research/work-items/RE-011-node115-evm-identity-batch-2`.
//!
//! `0x080e` (`0x38e0100`) takes one asset and uses the same reader. Evidence:
//! `research/work-items/RE-011-node115-evm-identity-batch-3`.

use crate::precompiles::{
    read_precompile_preflight_gas, read_precompile_total_gas, ReadPrecompileOutput,
};
use crate::system::{decode_integer_read, IntegerReadInput};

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
fn fixed_read<A, const N: usize>(
    input: &[u8],
    gas_limit: u64,
    decode: impl FnOnce(&[u8]) -> Option<A>,
    read: impl FnOnce(A) -> Result<[u64; N], String>,
) -> ReadPrecompileOutput {
    if !matches!(read_precompile_preflight_gas(input.len()), Some(gas) if gas <= gas_limit) {
        return ReadPrecompileOutput::OutOfGas;
    }
    let Some(argument) = decode(input) else {
        return ReadPrecompileOutput::Error("Invalid input".into());
    };
    let values = match read(argument) {
        Ok(values) => values,
        Err(message) => return ReadPrecompileOutput::Error(message),
    };
    let mut bytes = Vec::with_capacity(32 * N);
    for value in values {
        bytes.extend_from_slice(&[0; 24]);
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    match read_precompile_total_gas(input.len(), bytes.len()) {
        Some(gas_used) if gas_used <= gas_limit => ReadPrecompileOutput::Ok { gas_used, bytes },
        _ => ReadPrecompileOutput::OutOfGas,
    }
}

fn address_read<const N: usize>(
    input: &[u8],
    gas_limit: u64,
    read: impl FnOnce([u8; 20]) -> [u64; N],
) -> ReadPrecompileOutput {
    fixed_read(input, gas_limit, decode_address, |user| Ok(read(user)))
}

/// Asset resolved by `0x46aac00`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Market {
    Perp(u64),
    Spot(usize),
}

/// `0x080e`: best bid and offer. `books[dex][index]` is the book of perp asset
/// `10_000 * dex + index`. A resolver error becomes the precompile error text.
///
/// # Panics
/// Panics when a resolved perp asset has no book, like the node's unwrap at
/// `l1/src/dex_registry/perp_dex.rs:29:29` and index at `l1/src/books.rs:14:16`.
pub fn execute_bbo_precompile<B, D: AsRef<[B]>>(
    input: &[u8],
    gas_limit: u64,
    resolve: impl FnOnce(u32) -> Result<Market, String>,
    spot_bbo: impl FnOnce(usize) -> [u64; 2],
    books: &[D],
    book_bbo: impl FnOnce(&B) -> [u64; 2],
) -> ReadPrecompileOutput {
    let decode = |input: &[u8]| match decode_integer_read(0x080e, input) {
        Some(Ok(IntegerReadInput::Index(asset))) => Some(asset),
        _ => None,
    };
    fixed_read(input, gas_limit, decode, |asset| {
        Ok(match resolve(asset)? {
            Market::Spot(index) => spot_bbo(index),
            Market::Perp(asset) => {
                let dex = books
                    .get((asset / 10_000) as usize)
                    .expect("the node unwraps the book DEX");
                book_bbo(&dex.as_ref()[(asset % 10_000) as usize])
            }
        })
    })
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

    fn bbo(
        asset: u32,
        gas: u64,
        resolve: impl FnOnce(u32) -> Result<Market, String>,
    ) -> ReadPrecompileOutput {
        let books = [vec![[1, 2]], vec![[3, 4], [5, 6]]];
        execute_bbo_precompile(
            &word(u64::from(asset)),
            gas,
            resolve,
            |index| [index as u64, 9],
            &books,
            |book: &[u64; 2]| *book,
        )
    }

    #[test]
    fn bbo_reads_spot_and_perp_books() {
        let ok = |pair: [u64; 2]| Output {
            gas_used: 4168,
            bytes: pair.map(word).concat(),
        };
        assert_eq!(
            bbo(10_001, 4168, |a| Ok(Market::Perp(a.into()))),
            ok([5, 6])
        );
        assert_eq!(bbo(10_007, 4168, |_| Ok(Market::Spot(7))), ok([7, 9]));
        assert_eq!(bbo(0, 4167, |_| Ok(Market::Perp(0))), OutOfGas);
        assert_eq!(bbo(0, 2055, |_| panic!("state was read")), OutOfGas);
        assert_eq!(bbo(5, 4168, |a| Err(format!("bad {a}"))), Error("bad 5".into()));
        // A resolver error is returned before the output gas check.
        assert_eq!(bbo(5, 2056, |_| Err("bad".into())), Error("bad".into()));
    }

    #[test]
    #[should_panic(expected = "book DEX")]
    fn bbo_without_a_book_dex_panics() {
        bbo(0, u64::MAX, |_| Ok(Market::Perp(20_000)));
    }

    #[test]
    #[should_panic(expected = "first DEX")]
    fn empty_dex_list_panics() {
        execute_withdrawable_precompile(&input(), u64::MAX, &[] as &[u64], |_, _| 0);
    }
}
