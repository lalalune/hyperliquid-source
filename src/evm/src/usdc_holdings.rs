//! What the EVM holds of token 0 for the L1: the two calls into the EVM that the comparison `0x2c70160` makes after
//! each block (`0x29a9e60` without a reserve, `0x29aa110` with one).
//!
//! Compared with 665 runs of the target's code (`RE-011-i3918-usdc-check`).

use crate::executor::ExecError;
use crate::system_transactions::{balance_of, call_data, view};
use crate::u256::U256;
use crate::{keccak256, Address, EvmStateAdapter};

/// `token()`.
const TOKEN: [u8; 4] = [0xfc, 0x0c, 0x54, 0x6a];
/// Slot of the mapping from holder to balance.
const BALANCES_SLOT: u8 = 9;

const fn address(hex: &[u8; 40]) -> Address {
    const fn digit(c: u8) -> u8 {
        if c <= b'9' { c - b'0' } else { c - b'a' + 10 }
    }
    let (mut out, mut i) = ([0; 20], 0);
    while i < 20 {
        out[i] = digit(hex[2 * i]) << 4 | digit(hex[2 * i + 1]);
        i += 1;
    }
    out
}

/// The only wallet and token that count on Testnet (`0x601f80`, `0x601fa8`) and on Mainnet (`0x601f94`, `0x601fbc`).
const TESTNET: (Address, Address) = (
    address(b"0b80659a4076e9e93c7dbe0f10675a16a3e5c206"),
    address(b"2b3370ee501b4a559b57d449569354196457d8ab"),
);
const MAINNET: (Address, Address) = (
    address(b"6b9e773128f453f5c2c60935ee2de2cbc5390a24"),
    address(b"b88339cb7199b77e23db6e890353e22632ba630f"),
);

/// The balances of `wallet`, the `evm_contract` of token 0, and of `reserve` in the token that the wallet names.
/// `chain` counts from Local. `None` if the chain has another wallet or token, if a call fails, or if the wallet's
/// balance is not what its slot holds. The reserve's is not compared with a slot.
pub fn usdc_held(
    state: &mut EvmStateAdapter,
    chain: u8,
    wallet: &Address,
    reserve: Option<&Address>,
) -> Result<Option<(U256, U256)>, ExecError> {
    let known = match chain {
        0 | 1 => None,
        2 => Some(TESTNET),
        _ => Some(MAINNET),
    };
    if known.is_some_and(|(address, _)| address != *wallet) {
        return Ok(None);
    }
    let token = match view(state, wallet, call_data(TOKEN, &[]))?.as_deref() {
        Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, rest @ ..]) => rest.first_chunk::<20>().copied(),
        _ => None,
    };
    let Some(token) = token.filter(|token| known.is_none_or(|(_, address)| address == *token)) else {
        return Ok(None);
    };
    let mut held = |state: &mut EvmStateAdapter, who: &Address| -> Result<Option<U256>, ExecError> {
        let Some(balance) = balance_of(state, &token, who)? else { return Ok(None) };
        let mut key = [0; 64];
        key[12..32].copy_from_slice(who);
        key[63] = BALANCES_SLOT;
        let stored = U256::from_be_bytes(state.storage_peek(&token, &keccak256(&key)));
        Ok(Some(balance).filter(|balance| who != wallet || *balance == stored))
    };
    let Some(own) = held(state, wallet)? else { return Ok(None) };
    let Some(reserve) = reserve else { return Ok(Some((own, U256::ZERO))) };
    Ok(held(state, reserve)?.map(|reserve| (own, reserve)))
}
