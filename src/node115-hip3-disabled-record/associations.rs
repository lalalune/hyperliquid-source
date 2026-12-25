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
    array(&mut buf, len);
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

fn array(buf: &mut Encoded, len: u32) {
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
}

fn word(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

fn short(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?) as usize)
}

// Walk the same in-order sequence as the native cursor. Verify backlinks
// on descent so that we need no unchecked parent dereferences on ascent.
fn walk<'a>(
    id: u64,
    height: u64,
    parent: (u64, usize),
    offsets: (usize, usize),
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
    visit: &mut impl FnMut(&[u8], usize) -> Option<()>,
) -> Option<()> {
    let (index, edges) = offsets;
    if id == 0 || height >= 32 {
        return None;
    }
    let node = resolve(id)?;
    if word(node, 0)? != parent.0 || (parent.0 != 0 && short(node, index)? != parent.1) {
        return None;
    }
    let n = short(node, index + 2)?;
    if n > 11 || (n == 0 && (height != 0 || parent.0 != 0)) {
        return None;
    }
    for i in 0..=n {
        if height != 0 {
            walk(
                word(node, edges + 8 * i)?,
                height - 1,
                (id, i),
                offsets,
                resolve,
                visit,
            )?;
        }
        if i < n {
            visit(node, i)?;
        }
    }
    Some(())
}

/// Emit the address sequence of a single native sub-deployer row.
/// Resolve opaque nonzero node IDs to immutable node images. Only the
/// ordinary known-length path is supported. Discard output on failure,
/// including missing nodes, inconsistent links or a count mismatch.
pub fn write_sub_deployer_value<'a>(
    row: &[u8; 32],
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
    mut emit: impl FnMut(&[u8]),
) -> Option<()> {
    emit_value(row, &resolve, &mut |bytes| {
        emit(bytes);
        Some(())
    })
}

fn emit_value<'a>(
    row: &[u8; 32],
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
    emit: &mut impl FnMut(&[u8]) -> Option<()>,
) -> Option<()> {
    let root = word(row, 8)?;
    let mut left = if root == 0 {
        0
    } else {
        u32::try_from(word(row, 24)?).ok()?
    };
    let mut buf = Encoded {
        bytes: [0; 192],
        len: 0,
    };
    array(&mut buf, left);
    emit(buf.as_bytes())?;
    if left != 0 {
        walk(
            root,
            word(row, 16)?,
            (0, 0),
            (0xe4, 0xe8),
            resolve,
            &mut |node, i| {
                left = left.checked_sub(1)?;
                let at = 8 + 20 * i;
                buf.len = 0;
                super::schema::write_address(&mut buf, node.get(at..at + 20)?.try_into().ok()?);
                emit(buf.as_bytes())
            },
        )?;
    }
    (left == 0).then_some(())
}

/// Emit the seventh schema field for the ordinary tuple writer. Supply
/// the ring allocation or a resolver for the outer and nested trees.
/// A tree stores tags separately from their 24-byte address collections.
/// Discard any output on failure. Counts must fit the direct u32 path.
pub fn write_sub_deployers<'a>(
    schema: &[u8],
    storage: &[u8],
    mode: Mode,
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
    mut emit: impl FnMut(&[u8]),
) -> Option<()> {
    emit_field(schema, storage, mode, resolve, |bytes| {
        emit(bytes);
        Some(())
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum SubDeployerError<E> {
    InvalidInput,
    Write(E),
}

/// As write_sub_deployers, stopping at the first rejected wire item.
/// Both tuple modes write the pair header before its key. Successful
/// direct tuples need no closing byte. Discard partial output on error.
/// Each callback covers a logical header or string, including its length.
pub fn try_write_sub_deployers<'a, E>(
    schema: &[u8],
    storage: &[u8],
    mode: Mode,
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
    mut emit: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), SubDeployerError<E>> {
    let mut error = SubDeployerError::InvalidInput;
    emit_field(schema, storage, mode, resolve, |bytes| match emit(bytes) {
        Ok(()) => Some(()),
        Err(e) => {
            error = SubDeployerError::Write(e);
            None
        }
    })
    .ok_or(error)
}

fn emit_field<'a>(
    schema: &[u8],
    storage: &[u8],
    mode: Mode,
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
    mut emit: impl FnMut(&[u8]) -> Option<()>,
) -> Option<()> {
    let header = schema.get(0x50..0x70)?;
    let tree = word(header, 0)? == 1 << 63;
    let mut left = if tree && word(header, 8)? == 0 {
        0
    } else {
        u32::try_from(word(header, 24)?).ok()?
    };
    let mut buf = Encoded {
        bytes: [0; 192],
        len: 0,
    };
    if mode == Mode::Map {
        buf.string(b"sub_deployers");
        emit(buf.as_bytes())?;
        buf.len = 0;
    }
    array(&mut buf, left);
    emit(buf.as_bytes())?;
    let mut pair = |row: &[u8; 32]| {
        left = left.checked_sub(1)?;
        let key = encode_sub_deployer_key(row)?;
        emit(&[0x92])?;
        let mut name = key.as_bytes();
        if name[0] == 0x81 {
            // Map header, fixstr hip3Star, then the inner action.
            emit(&name[..1])?;
            emit(&name[1..10])?;
            name = &name[10..];
        }
        emit(name)?;
        emit_value(row, &resolve, &mut emit)
    };
    if tree {
        if word(header, 8)? != 0 && word(header, 24)? != 0 {
            walk(
                word(header, 8)?,
                word(header, 16)?,
                (0, 0),
                (0x110, 0x120),
                &resolve,
                &mut |node, i| {
                    let mut row = [0; 32];
                    row[0] = *node.get(0x114 + i)?;
                    let start = 8 + 24 * i;
                    row[8..].copy_from_slice(node.get(start..start + 24)?);
                    pair(&row)
                },
            )?;
        }
    } else {
        for row in sub_deployers(schema, storage)? {
            pair(row)?;
        }
    }
    (left == 0).then_some(())
}

/// Emit asset_to_oi_cap from either a ring or a tree. Resolve opaque tree
/// IDs to immutable images. Discard partial output on invalid tree input.
/// Only the ordinary direct tuple path with a u32 count is supported.
pub fn write_resolved_asset_caps<'a>(
    schema: &[u8],
    storage: &[u8],
    mode: Mode,
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
    mut emit: impl FnMut(&[u8]),
) -> Option<()> {
    let header = schema.get(0x30..0x50)?;
    if word(header, 0)? != 1 << 63 {
        return write_asset_caps(schema, storage, mode, emit);
    }
    let root = word(header, 8)?;
    let mut left = if root == 0 {
        0
    } else {
        u32::try_from(word(header, 24)?).ok()?
    };
    let mut buf = Encoded {
        bytes: [0; 192],
        len: 0,
    };
    if mode == Mode::Map {
        buf.string(b"asset_to_oi_cap");
    }
    array(&mut buf, left);
    emit(buf.as_bytes());
    if left != 0 {
        walk(
            root,
            word(header, 16)?,
            (0, 0),
            (0xb8, 0xc0),
            &resolve,
            &mut |node, i| {
                left = left.checked_sub(1)?;
                buf.len = 0;
                buf.append(&[0x92]);
                buf.unsigned(word(node, 8 + 8 * i)?);
                buf.unsigned(word(node, 0x60 + 8 * i)?);
                emit(buf.as_bytes());
                Some(())
            },
        )?;
    }
    (left == 0).then_some(())
}
