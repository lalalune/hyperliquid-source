//! Error 352 delegates to 0x5bd7df0. All offsets here are relative to
//! its argument at record +16. See RE-005-node115-action-eth-display.
use super::{narrow, nested, slice_at, word};
use std::fmt::Write;
use std::time::Duration;

fn hex(data: &[u8]) -> String {
    let mut text = String::from("0x");
    for byte in data {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn text<'a>(
    fields: &[u8],
    resolve: &mut impl FnMut(u64, usize) -> Option<&'a [u8]>,
) -> Option<&'a str> {
    std::str::from_utf8(slice_at(fields, resolve)?).ok()
}

fn duration(data: &[u8]) -> Option<Duration> {
    let ns = narrow(data, 8)?;
    if ns >= 1_000_000_000 {
        return None;
    }
    Some(Duration::new(word(data, 0)?, ns))
}

fn block(data: &[u8]) -> Option<String> {
    match *data.first()? {
        0 => {
            let hash = hex(data.get(2..34)?);
            match data[1] {
                canonical @ 0..=1 => Some(format!(
                    "RpcBlockHash {{ block_hash: {hash}, require_canonical: {} }}",
                    canonical == 1
                )),
                2 => Some(hash),
                _ => None,
            }
        }
        1 => match word(data, 8)? {
            5 => Some(format!("{:#x}", word(data, 16)?)),
            tag => Some(
                ["latest", "finalized", "safe", "earliest", "pending"]
                    .get(tag as usize)?
                    .to_string(),
            ),
        },
        _ => None,
    }
}

fn wide(data: &[u8], offset: usize) -> Option<u128> {
    Some(u128::from_le_bytes(
        data.get(offset..)?.get(..16)?.try_into().ok()?,
    ))
}

// Four little-endian limbs. Each step incorporates one base-256 digit.
fn amount(data: &[u8], offset: usize) -> Option<String> {
    let mut digits = vec![0u8];
    for &byte in data.get(offset..)?.get(..32)?.iter().rev() {
        let mut carry = u16::from(byte);
        for digit in &mut digits {
            carry += u16::from(*digit) * 256;
            *digit = (carry % 10) as u8;
            carry /= 10;
        }
        while carry != 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    Some(digits.iter().rev().map(|v| char::from(b'0' + v)).collect())
}

fn halt<'a>(
    data: &[u8],
    resolve: &mut impl FnMut(u64, usize) -> Option<&'a [u8]>,
) -> Option<String> {
    let Some(reason) = word(data, 0)?.checked_sub(1 << 63) else {
        return Some(format!(
            "PrecompileErrorWithContext({:?})",
            text(data.get(8..)?, resolve)?
        ));
    };
    if reason == 0 {
        let kind = [
            "Basic",
            "MemoryLimit",
            "Memory",
            "Precompile",
            "InvalidOperand",
            "ReentrancySentry",
        ]
        .get(*data.get(8)? as usize)?;
        return Some(format!("OutOfGas({kind})"));
    }
    Some(halt_literal(reason)?.to_owned())
}

// 0x5bd9750 accepts a big-endian word only when its high 24 bytes are zero.
fn abi_len(data: &[u8]) -> Option<usize> {
    if data.get(..24)? != [0; 24] {
        return None;
    }
    usize::try_from(u64::from_be_bytes(data.get(24..32)?.try_into().ok()?)).ok()
}

/// Text of an EVM revert with this output, as #115 `0x5bdd2f0` formats it. Vectors:
/// `RE-012-i11361-simulation-errors`.
#[must_use]
pub fn revert_message(output: &[u8]) -> String {
    match (!output.is_empty()).then(|| revert_reason(output)).flatten() {
        Some(reason) => format!("execution reverted: {reason}"),
        None => "execution reverted".to_owned(),
    }
}

fn panic_message(code: &[u8]) -> String {
    let full = hex(code);
    let digits = full[2..].trim_start_matches('0');
    let kind = match digits {
        "" => "generic/unspecified error",
        "1" => "assertion failed",
        "11" => "arithmetic underflow or overflow",
        "12" => "division or modulo by zero",
        "21" => "failed to convert value into enum type",
        "22" => "storage byte array incorrectly encoded",
        "31" => "called `.pop()` on an empty array",
        "32" => "array out-of-bounds access",
        "41" => "memory allocation error",
        "51" => "called an invalid internal function",
        // Only the known codes print with two digits.
        _ => return format!("panic: unknown code (0x{digits})"),
    };
    format!("panic: {kind} (0x{digits:0>2})")
}

fn revert_reason(data: &[u8]) -> Option<String> {
    // The first 4+32 bytes select the two structured paths at 0x5bd9010.
    if data.len() >= 36 {
        let payload = &data[4..];
        match data[..4] {
            [0x4e, 0x48, 0x7b, 0x71] => return Some(panic_message(&payload[..32])),
            [0x08, 0xc3, 0x79, 0xa0] => {
                let tail = payload.get(abi_len(payload)?..)?;
                let len = abi_len(tail)?;
                let bytes = tail.get(32..)?.get(..len)?;
                return Some(if bytes.is_empty() {
                    "<empty>".into()
                } else {
                    String::from_utf8_lossy(bytes).into_owned()
                });
            }
            _ => {}
        }
    }
    std::str::from_utf8(data).ok().map(str::to_owned)
}

fn transaction<'a>(
    data: &[u8],
    pool: bool,
    resolve: &mut impl FnMut(u64, usize) -> Option<&'a [u8]>,
    display: &mut impl FnMut(u64, u64) -> Option<String>,
) -> Option<String> {
    let selector = word(data, 0)?;
    if !pool && selector >= 38 {
        return None;
    }
    let value = || word(data, 8);
    Some(match selector {
        0 => format!(
            "nonce too low: next nonce {}, tx nonce {}",
            word(data, 16)?,
            value()?
        ),
        5 => format!(
            "insufficient funds for gas * price + value: have {} want {}",
            amount(data, 40)?,
            amount(data, 8)?
        ),
        6 => format!("gas required exceeds allowance ({})", value()?),
        17 => format!("out of gas: gas required exceeds: {}", value()?),
        18 => format!(
            "out of gas: gas exhausted during memory expansion: {}",
            value()?
        ),
        20 => format!(
            "out of gas: gas exhausted during precompiled contract execution: {}",
            value()?
        ),
        21 => format!("out of gas: invalid operand to an opcode: {}", value()?),
        22 if value()? == 0 => revert_message(&[]),
        22 => {
            let bytes = slice_at(data.get(16..)?, resolve)?;
            match revert_reason(bytes) {
                Some(reason) => format!("execution reverted: {reason}"),
                None => "execution reverted".to_owned(),
            }
        }
        23 => format!("EVM error: {}", halt(data.get(8..)?, resolve)?),
        32 => format!(
            "blob transaction exceeds max blobs per block; got {}",
            value()?
        ),
        36 => format!(
            "transaction priority fee below minimum required priority fee {}",
            wide(data, 16)?
        ),
        37 | 51 => return display(value()?, word(data, 16)?),
        45 => format!(
            "tx fee ({} wei) exceeds the configured cap ({} wei)",
            wide(data, 16)?,
            wide(data, 32)?
        ),
        47 => format!(
            "oversized data: transaction size {}, limit {}",
            value()?,
            word(data, 16)?
        ),
        _ => transaction_literal(selector)?.to_owned(),
    })
}

pub(super) fn render<'a>(
    fields: &[u8],
    resolve: &mut impl FnMut(u64, usize) -> Option<&'a [u8]>,
    display: &mut impl FnMut(u64, u64) -> Option<String>,
) -> Option<String> {
    let tag = *fields.first()?;
    Some(match tag {
        3 | 15 => return transaction(fields.get(16..)?, tag == 3, resolve, display),
        5 => format!(
            "header range not found, start block {}, end block {}",
            block(fields.get(8..)?)?,
            block(fields.get(48..)?)?
        ),
        10 => format!(
            "request beyond head block: requested {}, head {}",
            word(fields, 8)?,
            word(fields, 16)?
        ),
        16 => {
            let reason = match narrow(fields, 8)? {
                8 => format!(
                    "unexpected list length (got {}, expected {})",
                    word(fields, 24)?,
                    word(fields, 16)?
                ),
                9 => text(fields.get(16..)?, resolve)?.to_owned(),
                10 => return Some("transaction failed sender recovery".to_owned()),
                selector => decode_literal(selector)?.to_owned(),
            };
            format!("failed to decode raw block {reason}")
        }
        17 => format!(
            "account {} has both 'state' and 'stateDiff'",
            hex(fields.get(1..21)?)
        ),
        18 => [
            "could not sign",
            "unknown account",
            "given typed data is not valid",
            "invalid transaction request",
            "no chainid",
        ]
        .get(*fields.get(1)? as usize)?
        .to_string(),
        21 | 27 => text(fields.get(16..)?, resolve)?.to_owned(),
        26 => format!(
            "execution aborted (timeout = {:?})",
            duration(fields.get(8..)?)?
        ),
        29 => format!("Revm error: {}", text(fields.get(16..)?, resolve)?),
        30 => format!("Invalid bytecode: {}", text(fields.get(16..)?, resolve)?),
        31 => {
            let prefix = match narrow(fields, 8)? {
                0 => "Failed to convert transaction into RPC response: ",
                1 => "",
                _ => return None,
            };
            format!("{prefix}{}", text(fields.get(24..)?, resolve)?)
        }
        32 => format!(
            "Transaction {} was added to the mempool but wasn't confirmed within {:?}.",
            hex(fields.get(1..33)?),
            duration(fields.get(40..)?)?
        ),
        34 => format!(
            "call_many error in bundle {} and transaction {}: {}",
            word(fields, 8)?,
            word(fields, 16)?,
            text(fields.get(56..)?, resolve)?
        ),
        36 => return display(word(fields, 8)?, word(fields, 16)?),
        _ => nested::eth(tag)?.to_owned(),
    })
}

fn transaction_literal(index: u64) -> Option<&'static str> {
    match index {
        1 => Some("nonce too high"),
        2 => Some("nonce has max value"),
        3 => Some("insufficient funds for transfer"),
        4 => Some("max initcode size exceeded"),
        7 => Some("gas uint64 overflow"),
        8 => Some("intrinsic gas too low"),
        9 => Some("intrinsic gas too high"),
        10 => Some("gas limit too high"),
        11 => Some("transaction type not supported"),
        12 => Some("max priority fee per gas higher than max fee per gas"),
        13 => Some("max priority fee per gas higher than 2^256-1"),
        14 => Some("max fee per gas higher than 2^256-1"),
        15 => Some("max fee per gas less than block base fee"),
        16 => Some("sender is not an EOA"),
        19 => Some("out of memory: memory limit exceeded during memory expansion"),
        24 => Some("invalid chain ID"),
        25 => Some("transactions before Spurious Dragon should not have a chain ID"),
        26 => Some("transactions before Berlin should not have access list"),
        27 => Some("max_fee_per_blob_gas is not supported for blocks before the Cancun hardfork"),
        28 => Some("blob_versioned_hashes is not supported for blocks before the Cancun hardfork"),
        29 => Some("max fee per blob gas less than block blob gas fee"),
        30 => Some("blob hash version mismatch"),
        31 => Some("blob transaction missing blob hashes"),
        33 => Some("blob transaction is a create transaction"),
        34 => Some("EIP-7702 authorization list not supported"),
        35 => Some("EIP-7702 authorization list has invalid fields"),
        38 => Some("already known"),
        39 => Some("invalid sender"),
        40 => Some("transaction underpriced"),
        41 => Some("txpool is full"),
        42 => Some("replacement transaction underpriced"),
        43 => Some("exceeds block gas limit"),
        44 => Some("exceeds max transaction gas limit"),
        46 => Some("negative value"),
        48 => Some("max initcode size exceeded"),
        50 => Some("address already reserved"),
        _ => None,
    }
}

fn halt_literal(index: u64) -> Option<&'static str> {
    match index {
        1 => Some("OpcodeNotFound"),
        2 => Some("InvalidFEOpcode"),
        3 => Some("InvalidJump"),
        4 => Some("NotActivated"),
        5 => Some("StackUnderflow"),
        6 => Some("StackOverflow"),
        7 => Some("OutOfOffset"),
        8 => Some("CreateCollision"),
        9 => Some("PrecompileError"),
        11 => Some("NonceOverflow"),
        12 => Some("CreateContractSizeLimit"),
        13 => Some("CreateContractStartingWithEF"),
        14 => Some("CreateInitCodeSizeLimit"),
        15 => Some("OverflowPayment"),
        16 => Some("StateChangeDuringStaticCall"),
        17 => Some("CallNotAllowedInsideStatic"),
        18 => Some("OutOfFunds"),
        19 => Some("CallTooDeep"),
        _ => None,
    }
}

fn decode_literal(index: u32) -> Option<&'static str> {
    match index {
        0 => Some("overflow"),
        1 => Some("leading zero"),
        2 => Some("input too short"),
        3 => Some("non-canonical single byte"),
        4 => Some("non-canonical size"),
        5 => Some("unexpected length"),
        6 => Some("unexpected string"),
        7 => Some("unexpected list"),
        _ => None,
    }
}
