//! Node #115 read precompiles that take one ABI-encoded address:
//! `0x0803` (`0x38df640`), `0x0805` (`0x38e7c90`) and `0x0810` (`0x38e3cf0`).
//! Compiled evidence: `research/work-items/RE-011-node115-evm-identity-batch-2`.
//!
//! `0x080e` (`0x38e0100`) takes one asset and uses the same reader. Evidence:
//! `research/work-items/RE-011-node115-evm-identity-batch-3`.
//!
//! `0x0801` (`0x38e4880`) takes an address and an asset. Evidence:
//! `research/work-items/RE-011-node115-evm-identity-batch-6`.
//!
//! `0x080b` (`0x38e23a0`) and `0x0811` (`0x38e5d00`) are reconstructed without a
//! matching build. Evidence: `research/work-items/RE-011-node115-evm-spot-info-read`
//! and `research/work-items/RE-004-bole-user-reply-115`.

pub mod margin_rows;
pub mod vault_account;
pub mod vault_amount;
pub mod vault_clock;
pub mod vault_duration;
pub mod vault_index;
pub mod vault_lending;
pub mod vault_lockup;
pub mod vault_quote;
pub mod vault_reserve;
pub mod vault_rows;
pub mod vault_spot;
pub mod vault_time;
pub mod vault_user_index;
pub mod vault_valuation;

use crate::precompiles::{
    read_precompile_preflight_gas, read_precompile_total_gas, ReadPrecompileOutput,
};
use crate::system::{decode_integer_read, IntegerReadInput};

/// Decode the tuple `(address)`. Bytes after the first word are ignored.
pub(crate) fn decode_address(input: &[u8]) -> Option<[u8; 20]> {
    let word = input.first_chunk::<32>()?;
    if word[..12] != [0; 12] {
        return None;
    }
    word.last_chunk().copied()
}

/// 0x080f reads the DEX index before the address (0x38e3019).
pub(crate) fn decode_margin_input(input: &[u8]) -> Option<(u32, [u8; 20])> {
    let tuple = input.first_chunk::<64>()?;
    if tuple[..28] != [0; 28] {
        return None;
    }
    let dex = u32::from_be_bytes(*tuple[28..].first_chunk()?);
    Some((dex, decode_address(&tuple[32..])?))
}

fn push_word(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&[0; 24]);
    bytes.extend_from_slice(&value.to_be_bytes());
}

/// Shared reader: input gas, decode, read, then total gas. State is not read
/// when the input is out of gas or malformed, but is read before the output check.
fn encoded_read<A>(
    input: &[u8],
    gas_limit: u64,
    decode: impl FnOnce(&[u8]) -> Option<A>,
    read: impl FnOnce(A) -> Result<Vec<u8>, String>,
) -> ReadPrecompileOutput {
    if !matches!(read_precompile_preflight_gas(input.len()), Some(gas) if gas <= gas_limit) {
        return ReadPrecompileOutput::OutOfGas;
    }
    let Some(argument) = decode(input) else {
        return ReadPrecompileOutput::Error("Invalid input".into());
    };
    let bytes = match read(argument) {
        Ok(bytes) => bytes,
        Err(message) => return ReadPrecompileOutput::Error(message),
    };
    match read_precompile_total_gas(input.len(), bytes.len()) {
        Some(gas_used) if gas_used <= gas_limit => ReadPrecompileOutput::Ok { gas_used, bytes },
        _ => ReadPrecompileOutput::OutOfGas,
    }
}

/// [`encoded_read`] with a fixed number of output words.
fn fixed_read<A, const N: usize>(
    input: &[u8],
    gas_limit: u64,
    decode: impl FnOnce(&[u8]) -> Option<A>,
    read: impl FnOnce(A) -> Result<[u64; N], String>,
) -> ReadPrecompileOutput {
    encoded_read(input, gas_limit, decode, |argument| {
        let mut bytes = Vec::with_capacity(32 * N);
        for value in read(argument)? {
            push_word(&mut bytes, value);
        }
        Ok(bytes)
    })
}

fn address_read<const N: usize>(
    input: &[u8],
    gas_limit: u64,
    read: impl FnOnce([u8; 20]) -> [u64; N],
) -> ReadPrecompileOutput {
    fixed_read(input, gas_limit, decode_address, |user| Ok(read(user)))
}

/// 0x0802 (0x38e06a0). Look up the second address, then pass the first
/// to both row helpers. The timestamp helper returns packed date, seconds
/// and nanoseconds. State layout and the nonempty context are caller-owned.
/// On a miss the formatter normally returns an error. Its special native
/// tag 0x8000000000000024 instead forwards two words to the common encoder.
/// Reachability of that formatter result for tag 7 is unknown.
pub fn execute_vault_precompile<R>(
    input: &[u8],
    gas_limit: u64,
    lookup: impl FnOnce(&[u8; 20]) -> Option<R>,
    value: impl FnOnce(&R, &[u8; 20]) -> u64,
    time: impl FnOnce(&R, &[u8; 20]) -> (i32, u32, u32),
    missing: impl FnOnce(u16, &[u8; 20]) -> Result<[u64; 2], String>,
) -> ReadPrecompileOutput {
    fixed_read(input, gas_limit, decode_vault_input, |(user, vault)| {
        let Some(row) = lookup(&vault) else {
            return missing(7, &vault);
        };
        let amount = value(&row, &user);
        let (date, seconds, nanos) = time(&row, &user);
        Ok([amount, vault_time::vault_millis(date, seconds, nanos)])
    })
}

pub(crate) fn decode_vault_input(input: &[u8]) -> Option<([u8; 20], [u8; 20])> {
    Some((decode_address(input)?, decode_address(input.get(32..)?)?))
}

/// 0x080f (0x38e2e10). A missing account uses the shared fallback
/// before calling the summary helper. The two outer words are signed.
/// The caller supplies state lookup, the calculation at 0x3beb980 and
/// the error text formatter at 0x46de430.
pub fn execute_margin_summary_precompile<'a, D, A>(
    input: &[u8],
    gas_limit: u64,
    dexes: &'a [D],
    fallback: &'a A,
    lookup: impl FnOnce(&'a D, &[u8; 20]) -> Option<&'a A>,
    summary: impl FnOnce(&D, &A) -> (i64, u64, u64, i64),
    describe: impl FnOnce(u16) -> String,
) -> ReadPrecompileOutput {
    fn push_signed(bytes: &mut Vec<u8>, value: i64) {
        bytes.extend_from_slice(&[if value < 0 { 0xff } else { 0 }; 24]);
        bytes.extend_from_slice(&value.to_be_bytes());
    }

    encoded_read(input, gas_limit, decode_margin_input, |(index, user)| {
        let dex = dexes.get(index as usize).ok_or_else(|| describe(0x156))?;
        let account = lookup(dex, &user).unwrap_or(fallback);
        let (first, second, third, fourth) = summary(dex, account);
        let mut bytes = Vec::with_capacity(128);
        push_signed(&mut bytes, first);
        push_word(&mut bytes, second);
        push_word(&mut bytes, third);
        push_signed(&mut bytes, fourth);
        Ok(bytes)
    })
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

/// Asset error of `0x0801`, with its node error tag. The node turns it into text
/// through `0x46de430`, which is not modelled here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BalanceAssetError {
    /// `0xfa`: the token index is not below the token count.
    UnknownToken(u64),
    /// `0x195`: an outcome asset resolved to a perp.
    NotSpotAsset,
}

/// Decode the tuple `(address,uint64)`. Bytes after the second word are ignored.
fn decode_address_u64(input: &[u8]) -> Option<([u8; 20], u64)> {
    let word = input.get(32..64)?;
    if word[..24] != [0; 24] {
        return None;
    }
    let value = u64::from_be_bytes(*word.last_chunk()?);
    Some((decode_address(input)?, value))
}

/// `0x0801`: total, hold and entry notional of one token balance.
///
/// An asset of at least 100,000,000 that fits in `u32` and whose offset ends in
/// 0 or 1 goes through `resolve`, and selects `pair_tokens[index]`, the first
/// token of the pair. Any other asset is the token index itself. A user without
/// the token, or without an account, has three zeros.
///
/// # Panics
/// Panics when a resolved pair is out of range, like the node's index at
/// `l1/src/spot_meta.rs:590:25`.
pub fn execute_spot_balance_precompile(
    input: &[u8],
    gas_limit: u64,
    token_count: u64,
    pair_tokens: &[u64],
    resolve: impl FnOnce(u32) -> Result<Market, String>,
    describe: impl FnOnce(BalanceAssetError) -> String,
    balance: impl FnOnce(&[u8; 20], u64) -> Option<[u64; 3]>,
) -> ReadPrecompileOutput {
    const OUTCOMES: u32 = 100_000_000;
    fixed_read(input, gas_limit, decode_address_u64, |(user, asset)| {
        let outcome = u32::try_from(asset)
            .ok()
            .filter(|asset| *asset >= OUTCOMES && (asset - OUTCOMES) % 10 <= 1);
        let token = match outcome {
            Some(outcome) => match resolve(outcome)? {
                Market::Spot(index) => pair_tokens[index],
                Market::Perp(_) => return Err(describe(BalanceAssetError::NotSpotAsset)),
            },
            None if asset < token_count => asset,
            None => return Err(describe(BalanceAssetError::UnknownToken(asset))),
        };
        Ok(balance(&user, token).unwrap_or_default())
    })
}

/// Asset error of `0x0811`, with its node error tag. The node turns it into text
/// through `0x46de430`, which is not modelled here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LendingError {
    /// `0xfa`: the token index is not below the token count.
    UnknownToken(u64),
    /// `0xf1` with a zero byte: the token has no reserve, or the user no entry.
    NotLent,
}

/// One side of a user's lending position. The names are descriptive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LendingAmount {
    pub basis: u64,
    pub scaled: u64,
}

impl LendingAmount {
    /// Basis and present value, `floor(scaled * index / 10^14)`. Both are zero
    /// when the value does not fit in `u64`. Node helper: `0x46df170`.
    fn words(self, index: u64) -> [u64; 2] {
        const INDEX_ONE: u128 = 100_000_000_000_000;
        let value = u128::from(self.scaled) * u128::from(index) / INDEX_ONE;
        u64::try_from(value).map_or([0; 2], |value| [self.basis, value])
    }
}

/// `0x0811`: basis and value of both sides of one user's lending position.
///
/// `indices` returns the reserve's two indices, at reserve `+0x58` and `+0x78`.
/// They scale the first and second amount of the user's entry. The user is not
/// looked up when the token has no reserve.
pub fn execute_lending_position_precompile(
    input: &[u8],
    gas_limit: u64,
    token_count: u64,
    indices: impl FnOnce(u64) -> Option<[u64; 2]>,
    describe: impl FnOnce(LendingError) -> String,
    position: impl FnOnce(&[u8; 20], u64) -> Option<[LendingAmount; 2]>,
) -> ReadPrecompileOutput {
    fixed_read(input, gas_limit, decode_address_u64, |(user, token)| {
        if token >= token_count {
            return Err(describe(LendingError::UnknownToken(token)));
        }
        let found = indices(token).and_then(|indices| Some((indices, position(&user, token)?)));
        let Some((indices, [first, second])) = found else {
            return Err(describe(LendingError::NotLent));
        };
        let [a, b] = first.words(indices[0]);
        let [c, d] = second.words(indices[1]);
        Ok([a, b, c, d])
    })
}

/// Outcome token of a spot pair: the outcome id and its side, 0 or 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Outcome {
    pub id: u64,
    pub side: bool,
}

/// Display name of a spot pair.
fn spot_pair_name(index: u32, outcome: Option<Outcome>) -> String {
    const OUTCOMES: u64 = 100_000_000;
    match outcome {
        // The node saturates the asset number, then subtracts its offset again.
        Some(Outcome { id, side }) => {
            let asset = (id.saturating_mul(10))
                .saturating_add(u64::from(side))
                .saturating_add(OUTCOMES);
            format!("#{}", asset - OUTCOMES)
        }
        None if index == 0 => "PURR/USDC".into(),
        None => format!("@{index}"),
    }
}

/// `0x080b`: the ABI encoding of `(string name, uint64[2] tokens)` for one pair.
///
/// `outcome` resolves the pair's first token; a failed lookup counts as `None`.
/// `unknown_pair` is the text of node error `0x66`, for an index that is not
/// below both 10,000 and the pair count.
pub fn execute_spot_info_precompile(
    input: &[u8],
    gas_limit: u64,
    pairs: &[[u64; 2]],
    outcome: impl FnOnce(u64) -> Option<Outcome>,
    unknown_pair: impl FnOnce(u32) -> String,
) -> ReadPrecompileOutput {
    let decode = |input: &[u8]| match decode_integer_read(0x080b, input) {
        Some(Ok(IntegerReadInput::Index(index))) => Some(index),
        _ => None,
    };
    encoded_read(input, gas_limit, decode, |index| {
        let pair = pairs.get(index as usize).filter(|_| index < 10_000);
        let Some(&[base, quote]) = pair else {
            return Err(unknown_pair(index));
        };
        let name = spot_pair_name(index, outcome(base));
        let mut bytes = Vec::new();
        // Offset of the tuple, offset of the name in it, tokens, then the name.
        for value in [0x20, 0x60, base, quote, name.len() as u64] {
            push_word(&mut bytes, value);
        }
        bytes.extend_from_slice(name.as_bytes());
        bytes.resize(bytes.len().next_multiple_of(32), 0);
        Ok(bytes)
    })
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

    fn spot_balance(asset: u64, resolved: Result<Market, String>) -> ReadPrecompileOutput {
        execute_spot_balance_precompile(
            &[input(), word(asset)].concat(),
            6280,
            3,
            &[2, 0],
            |_| resolved,
            |error| format!("{error:?}"),
            |user, token| (*user == USER && token != 1).then_some([token, 10, 20]),
        )
    }

    #[test]
    fn spot_balance_selects_the_token() {
        let ok = |values: [u64; 3]| Output {
            gas_used: 6280,
            bytes: values.map(word).concat(),
        };
        let unused = || Err("resolver was used".to_string());
        assert_eq!(spot_balance(2, unused()), ok([2, 10, 20]));
        assert_eq!(spot_balance(1, unused()), ok([0; 3]));
        let resolved = spot_balance(100_000_011, Ok(Market::Spot(0)));
        assert_eq!(resolved, ok([2, 10, 20]));
        // The pair's token is not checked against the token count.
        let resolved = spot_balance(100_000_010, Ok(Market::Spot(1)));
        assert_eq!(resolved, ok([0, 10, 20]));
    }

    #[test]
    fn spot_balance_rejects_other_assets() {
        for asset in [3, 100_000_002, 99_999_999, (1 << 32) + 100_000_000] {
            let expected = Error(format!("UnknownToken({asset})"));
            assert_eq!(spot_balance(asset, Ok(Market::Spot(0))), expected);
        }
        let perp = spot_balance(100_000_000, Ok(Market::Perp(0)));
        assert_eq!(perp, Error("NotSpotAsset".into()));
        let failed = spot_balance(100_000_001, Err("resolver".into()));
        assert_eq!(failed, Error("resolver".into()));
    }

    #[test]
    fn spot_balance_rejects_malformed_input() {
        let full = [input(), word(0)].concat();
        let run = |input: &[u8]| {
            let never = |_: &[u8; 20], _| panic!("state was read");
            execute_spot_balance_precompile(
                input,
                u64::MAX,
                1,
                &[],
                |_| unreachable!(),
                |_| unreachable!(),
                never,
            )
        };
        assert_eq!(run(&full[..63]), Error("Invalid input".into()));
        for at in (0..12).chain(32..56) {
            let mut bad = full.clone();
            bad[at] = 1;
            assert_eq!(run(&bad), Error("Invalid input".into()), "byte {at}");
        }
    }

    #[test]
    #[should_panic(expected = "out of bounds")]
    fn spot_balance_panics_on_a_missing_pair() {
        spot_balance(100_000_000, Ok(Market::Spot(2)));
    }

    fn lending(token: u64, gas: u64, scaled: [u64; 2]) -> ReadPrecompileOutput {
        let [a, b] = scaled;
        execute_lending_position_precompile(
            &[input(), word(token)].concat(),
            gas,
            4,
            |token| (token != 1).then_some([150_000_000_000_000, 200_000_000_000_000]),
            |error| format!("{error:?}"),
            |user, token| {
                assert_eq!((*user, token == 1), (USER, false));
                let amount = |basis, scaled| LendingAmount { basis, scaled };
                (token != 2).then_some([amount(7, a), amount(8, b)])
            },
        )
    }

    #[test]
    fn lending_position_scales_each_side() {
        let ok = |values: [u64; 4]| Output {
            gas_used: 1000 + 33 * 192,
            bytes: values.map(word).concat(),
        };
        assert_eq!(lending(0, 7336, [3, 5]), ok([7, 4, 8, 10]));
        // Each side that exceeds u64 is zeroed on its own.
        let half = u64::MAX / 2;
        assert_eq!(lending(3, 7336, [1, half]), ok([7, 1, 8, u64::MAX - 1]));
        assert_eq!(lending(3, 7336, [1, half + 1]), ok([7, 1, 0, 0]));
        assert_eq!(lending(3, 7336, [u64::MAX, 1]), ok([0, 0, 8, 2]));
        assert_eq!(lending(0, 7335, [3, 5]), OutOfGas);
    }

    #[test]
    fn lending_position_reports_missing_state() {
        let error = |text: &str| Error(text.into());
        assert_eq!(lending(4, 3112, [0; 2]), error("UnknownToken(4)"));
        // The lookup of the user asserts that token 1, without a reserve, is not used.
        assert_eq!(lending(1, 3112, [0; 2]), error("NotLent"));
        assert_eq!(lending(2, 3112, [0; 2]), error("NotLent"));
        assert_eq!(lending(4, 3111, [0; 2]), OutOfGas);
    }

    fn spot_info(index: u32, gas: u64, outcome: Option<Outcome>) -> ReadPrecompileOutput {
        let pairs = vec![[11, 12]; 10_001];
        execute_spot_info_precompile(
            &word(index.into()),
            gas,
            &pairs[..if index == 5 { 5 } else { 10_001 }],
            |token| {
                assert_eq!(token, 11);
                outcome
            },
            |index| format!("unknown {index}"),
        )
    }

    #[test]
    fn spot_info_encodes_the_name_and_tokens() {
        let info = |index, outcome, name: &str| {
            let mut text = name.as_bytes().to_vec();
            text.resize(32, 0);
            let words = [0x20, 0x60, 11, 12, name.len() as u64].map(word).concat();
            let expected = Output {
                gas_used: 1000 + 33 * 224,
                bytes: [words, text].concat(),
            };
            assert_eq!(spot_info(index, 8392, outcome), expected);
        };
        let outcome = |id, side| Some(Outcome { id, side });
        info(0, None, "PURR/USDC");
        info(9_999, None, "@9999");
        info(0, outcome(0, false), "#0");
        info(3, outcome(12, true), "#121");
        // Saturated at u64::MAX before 100,000,000 is taken off.
        info(3, outcome(u64::MAX, true), "#18446744073609551615");
        assert_eq!(spot_info(0, 8391, None), OutOfGas);
    }

    #[test]
    fn spot_info_rejects_unknown_pairs_and_bad_input() {
        for index in [5, 10_000, u32::MAX] {
            let expected = Error(format!("unknown {index}"));
            assert_eq!(spot_info(index, 2056, None), expected);
        }
        assert_eq!(spot_info(5, 2055, None), OutOfGas);
        let run = |input: &[u8]| {
            execute_spot_info_precompile(
                input,
                u64::MAX,
                &[[0; 2]],
                |_| panic!("state was read"),
                |_| unreachable!(),
            )
        };
        assert_eq!(run(&word(0)[..31]), Error("Invalid input".into()));
        assert_eq!(run(&word(1 << 32)), Error("Invalid input".into()));
    }
}
