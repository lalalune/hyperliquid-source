//! Logical in-order traversal of the split key/value nodes consumed by 0x37c6220.
use super::{word, Allocations, SnapshotError, SnapshotError::*};

fn short(node: &[u8], offset: usize) -> Result<usize, SnapshotError> {
    let data = node.get(offset..offset + 2).ok_or(Truncated)?;
    Ok(u16::from_le_bytes(data.try_into().unwrap()) as usize)
}

pub(super) fn total(user: &[u8], memory: &Allocations<'_>) -> Result<u64, SnapshotError> {
    let root = word(user, 0xa8)?;
    if root == 0 {
        return Ok(0);
    }
    let mut remaining = word(user, 0xb8)?;
    if remaining == 0 {
        return Ok(0);
    }
    let height = word(user, 0xb0)?;
    // Even binary branching at height 64 cannot fit the native count.
    if height >= 64 || remaining > (memory.len() as u64).saturating_mul(11) {
        return Err(InvalidLayout);
    }
    let sum = visit(memory, root, height, None, &mut remaining)?;
    if remaining != 0 {
        return Err(InvalidLayout);
    }
    Ok(sum)
}

fn visit(
    memory: &Allocations<'_>,
    address: u64,
    height: u64,
    parent: Option<(u64, usize)>,
    remaining: &mut u64,
) -> Result<u64, SnapshotError> {
    let node = memory.get(&address).ok_or(MissingAllocation)?;
    let up = word(node, 0x210)?;
    if let Some((base, edge)) = parent {
        if up != base || short(node, 0x270)? != edge {
            return Err(InvalidLayout);
        }
    } else if up != 0 {
        return Err(InvalidLayout);
    }
    let len = short(node, 0x272)?;
    if !(1..=11).contains(&len) || len as u64 > *remaining {
        return Err(InvalidLayout);
    }
    *remaining -= len as u64;
    let mut sum = 0u64;
    for edge in 0..=len {
        if height != 0 {
            let child = word(node, 0x278 + edge * 8)?;
            if child == 0 {
                return Err(InvalidLayout);
            }
            let subtotal = visit(memory, child, height - 1, Some((address, edge)), remaining)?;
            sum = sum.saturating_add(subtotal);
        }
        if edge < len {
            sum = sum.saturating_add(word(node, edge * 48)?);
        }
    }
    Ok(sum)
}
