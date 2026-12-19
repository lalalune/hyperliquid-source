//! Node #115 EVM-log deposit filter `0x42100c0`: the record a block builder (`0x29a6b90`, `0x5601e50`,
//! `0x5605ee0`) pushes for one log before it tries the CoreWriter parser. Evidence and the interpreted
//! vectors: `research/work-items/RE-011-i3918-evm-deposit-log-filter`.

use crate::deposit_logs::{decode_received, decode_transfer};
use crate::journal::Log;
use crate::system::HYPE_SYSTEM_ADDRESS;

type Address = [u8; 20];

/// `mov esi, 0xa` at `0x4210259`: native HYPE amounts drop ten decimals.
pub const HYPE_EXPONENT: i8 = 10;

/// The 0x48-byte payload of the `Some` the filter writes (`out+0x08..+0x4c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepositRecord {
    /// `out+0x08`, the 32 bytes the caller passes in `r8`.
    pub context: [u8; 32],
    /// `out+0x28`
    pub token: u64,
    /// `out+0x30`, the scaled amount from `0x434f910`.
    pub amount: u64,
    /// `out+0x38`, the `Received` user or the `Transfer` sender.
    pub user: Address,
}

/// `0x20`, eleven zero bytes, then the token index big-endian (`0x42105ab..0x42105c7`).
pub fn token_system_address(token: u64) -> Address {
    let mut address = [0; 20];
    address[0] = 0x20;
    address[12..].copy_from_slice(&token.to_be_bytes());
    address
}

/// The amount `0x434f910` returns (the other crates model its in-place side effects; this filter discards the
/// word afterwards): a positive exponent divides by `10^e` and truncates, a negative one multiplies; `10^|e|`
/// must fit in `u64` and the result must be below `0x0ccccccccccccccc`.
pub fn scale(word: &[u8; 32], exponent: i8) -> Option<u64> {
    let factor = 10u64.checked_pow(u32::from(exponent.unsigned_abs()))?;
    let mut limbs = [0u64; 4];
    for (limb, chunk) in limbs.iter_mut().zip(word.rchunks_exact(8)) {
        *limb = u64::from_be_bytes(chunk.try_into().expect("8 bytes"));
    }
    if exponent < 0 {
        let mut carry = 0u128;
        for limb in &mut limbs {
            let wide = u128::from(*limb) * u128::from(factor) + carry;
            *limb = wide as u64;
            carry = wide >> 64;
        }
        if carry != 0 {
            return None;
        }
    } else {
        let mut remainder = 0u128;
        for limb in limbs.iter_mut().rev() {
            let dividend = (remainder << 64) | u128::from(*limb);
            *limb = (dividend / u128::from(factor)) as u64;
            remainder = dividend % u128::from(factor);
        }
    }
    match limbs {
        [amount, 0, 0, 0] if amount < 0x0ccc_cccc_cccc_cccc => Some(amount),
        _ => None,
    }
}

/// Returns the record `0x42100c0` writes for `log`, or `None` (`out+0 = 0`).
///
/// `tokens` maps an emitting contract to `(token, exponent)`: the value at `+0x18` and the signed byte at
/// `+0x20` of the map row. `hype_token` is the caller's `Option<u64>` (`rcx`).
pub fn deposit_record(
    log: &Log,
    tokens: impl Fn(&Address) -> Option<(u64, i8)>,
    hype_token: Option<u64>,
    context: &[u8; 32],
) -> Option<DepositRecord> {
    // 0x42100da..0x4210105: only a 0x2222..22 log reaches the `Received` decoder.
    if log.address == HYPE_SYSTEM_ADDRESS {
        // A refused decode, a zero amount or no HYPE token falls through to the token map.
        if let (Ok(received), Some(token)) = (decode_received(&log.topics, &log.data), hype_token) {
            if received.amount != [0; 32] {
                let amount = scale(&received.amount, HYPE_EXPONENT)?;
                return Some(DepositRecord { context: *context, token, amount, user: received.user });
            }
        }
    }
    let (token, exponent) = tokens(&log.address)?;
    let transfer = decode_transfer(&log.topics, &log.data).ok()?;
    // 0x4210526..0x42105f5: the HYPE token must be sent to 0x2222..22, any other to its system address.
    let recipient = if hype_token == Some(token) {
        HYPE_SYSTEM_ADDRESS
    } else {
        token_system_address(token)
    };
    if transfer.to != recipient {
        return None;
    }
    let amount = scale(&transfer.value, exponent)?;
    Some(DepositRecord { context: *context, token, amount, user: transfer.from })
}
