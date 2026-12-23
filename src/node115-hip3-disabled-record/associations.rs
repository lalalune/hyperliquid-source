//! Schema associations at +0x30 and +0x50. Never follow captured pointers.
use super::{Encoded, Mode};

/// The supplied backing span starts at the allocation base. The caller
/// resolves it separately, including any unused slots. Only live rows
/// are returned. A nonempty tree needs another traversal and is rejected.
fn rows<'a, const N: usize>(
    header: &[u8],
    storage: &'a [u8],
) -> Option<impl Iterator<Item = &'a [u8; N]> + Clone + use<'a, N>> {
    let word = |at| {
        Some(usize::from_le_bytes(
            header.get(at..at + 8)?.try_into().ok()?,
        ))
    };
    let capacity = word(0)?;
    let (first, second) = if capacity == 1 << 63 {
        if word(8)? != 0 && word(24)? != 0 {
            return None;
        }
        (&storage[..0], &storage[..0])
    } else {
        let len = word(24)?;
        let slots = storage.get(..capacity.checked_mul(N)?)?;
        if len > capacity {
            return None;
        }
        let head = if len == 0 { 0 } else { word(16)? };
        // The writer reduces the start by at most one capacity.
        let start = head.checked_sub(capacity).unwrap_or(head);
        if len != 0 && start >= capacity {
            return None;
        }
        let count = len.min(capacity - start);
        (
            &slots[start * N..(start + count) * N],
            &slots[..(len - count) * N],
        )
    };
    Some(
        first
            .as_chunks::<N>()
            .0
            .iter()
            .chain(second.as_chunks::<N>().0),
    )
}

/// Logical order of native 16-byte key/value pairs. Supply the separately
/// resolved backing allocation. Nonempty trees and invalid spans return None.
pub fn asset_caps<'a>(
    schema: &[u8],
    storage: &'a [u8],
) -> Option<impl Iterator<Item = &'a [u8; 16]> + Clone> {
    rows(schema.get(0x30..)?, storage)
}

/// Logical order of 32-byte associations, with the nested value at +8.
/// Storage and tree restrictions are the same as for asset_caps.
pub fn sub_deployers<'a>(
    schema: &[u8],
    storage: &'a [u8],
) -> Option<impl Iterator<Item = &'a [u8; 32]>> {
    rows(schema.get(0x50..)?, storage)
}

/// Emit the sixth field for the ordinary tuple writer (serializer +12
/// differs from 2). No bytes are emitted for unsupported input.
pub fn write_asset_caps(
    schema: &[u8],
    storage: &[u8],
    mode: Mode,
    mut emit: impl FnMut(&[u8]),
) -> Option<()> {
    let pairs = asset_caps(schema, storage)?;
    let len = u32::try_from(pairs.clone().count()).ok()?;
    let mut buf = Encoded {
        bytes: [0; 192],
        len: 0,
    };
    if mode == Mode::Map {
        buf.string(b"asset_to_oi_cap");
    }
    match len {
        0..=15 => buf.append(&[0x90 | len as u8]),
        16..=65535 => {
            buf.append(&[0xdc]);
            buf.append(&(len as u16).to_be_bytes());
        }
        _ => {
            buf.append(&[0xdd]);
            buf.append(&len.to_be_bytes());
        }
    }
    emit(buf.as_bytes());
    for pair in pairs {
        buf.len = 0;
        buf.append(&[0x92]);
        for word in pair.as_chunks::<8>().0 {
            buf.unsigned(u64::from_le_bytes(*word));
        }
        emit(buf.as_bytes());
    }
    Some(())
}

/// Encode the first member of a sub_deployers pair (0x2255d5c).
/// Pass the native row returned by sub_deployers. Only its first byte
/// is examined. The outer schema mode does not affect this key.
/// Reject tags outside the observed tables before indexing either one.
pub fn encode_sub_deployer_key(row: &[u8; 32]) -> Option<Encoded> {
    const STAR: [&[u8]; 8] = [
        b"modifyApproval",
        b"modifyBackstopLiquidatorApproval",
        b"setReduceOnly",
        b"cancel",
        b"cancelAll",
        b"order",
        b"sendAsset",
        b"setOracle",
    ];
    const DIRECT: [&[u8]; 15] = [
        b"registerAsset",
        b"setOracle",
        b"insertMarginTable",
        b"setFeeRecipient",
        b"haltTrading",
        b"setMarginTableIds",
        b"setOpenInterestCaps",
        b"setFundingMultipliers",
        b"setMarginModes",
        b"setDeployerFees",
        b"setFundingInterestRates",
        b"disableDex",
        b"setPerpAnnotation",
        b"migrateDexQuoteToken",
        b"setFundingClamps",
    ];
    let mut out = Encoded {
        bytes: [0; 192],
        len: 0,
    };
    let index = usize::from(row[0]);
    if let Some(name) = STAR.get(index) {
        out.append(&[0x81]);
        out.string(b"hip3Star");
        out.string(name);
    } else {
        out.string(DIRECT.get(index - STAR.len())?);
    }
    Some(out)
}
