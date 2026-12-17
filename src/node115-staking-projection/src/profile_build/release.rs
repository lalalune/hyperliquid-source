//! Normal profile set destruction (node #115, 0x3934540).
use super::growth::LEAF;
use crate::{short, word};

/// Report (address, size) in release order for a successful build_in result.
/// The caller retains the backing arena. This is an event trace, never
/// authority to free arbitrary memory. Invalid views may emit a prefix.
pub fn visit_releases(
    header: &[u8; 24],
    arena: &[u8],
    base: u64,
    mut release: impl FnMut(u64, usize),
) -> Option<()> {
    let mut address = word(header, 0)?;
    let mut remaining = word(header, 16)?;
    if address == 0 {
        return (remaining == 0).then_some(());
    }
    let mut level = word(header, 8)?;
    let height = level;
    let mut edge = 0;
    let mut budget = arena.len() / LEAF;
    if height >= budget as u64 {
        return None;
    }
    loop {
        let size = if level == 0 { LEAF } else { LEAF + 96 };
        let node = arena
            .get(address.checked_sub(base)? as usize..)?
            .get(..size)?;
        let count = short(node, 0x21a)?;
        if count > 11 || edge > count + 1 {
            return None;
        }
        if level > 0 && edge <= count {
            let child = word(node, LEAF + 8 * edge)?;
            let bytes = arena.get(child.checked_sub(base)? as usize..)?;
            if child == 0 || word(bytes, 0x210)? != address || short(bytes, 0x218)? != edge {
                return None;
            }
            address = child;
            level -= 1;
            edge = 0;
            continue;
        }
        remaining = remaining.checked_sub(count as u64)?;
        budget = budget.checked_sub(1)?;
        let parent = word(node, 0x210)?;
        if (parent == 0) != (level == height) {
            return None;
        }
        release(address, size);
        if parent == 0 {
            return (remaining == 0).then_some(());
        }
        edge = short(node, 0x218)? + 1;
        level += 1;
        address = parent;
    }
}
