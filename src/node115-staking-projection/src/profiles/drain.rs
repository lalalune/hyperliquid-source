//! Consuming iterator effects at #115 0x3911120 and 0x3909ff0.
use super::submit::Cleanup;
use crate::{short, word};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainEvent {
    Item { node: u64, level: u64, index: usize },
    Release { address: u64, bytes: u64 },
}

impl Cleanup {
    /// Observe complete cleanup of a well-formed record in a borrowed arena.
    /// Releases are observations only. Invalid views may emit a prefix before
    /// returning None. Do not use the trace to free untrusted addresses.
    pub fn visit(self, arena: &[u8], base: u64, mut emit: impl FnMut(DrainEvent)) -> Option<()> {
        use DrainEvent::*;
        let (leaf, [mut node, height, mut left]) = match self {
            Self::Buffer { address, bytes } => {
                emit(Release { address, bytes });
                return Some(());
            }
            Self::Drain { tree: None, .. } => return Some(()),
            Self::Drain {
                second,
                tree: Some(header),
            } => (if second { 16 } else { 368 }, header),
        };
        let mut budget = arena.len() / leaf;
        if height >= budget as u64 || node == 0 {
            return None;
        }
        let mut level = height;
        // On ascent the incoming edge is also the next separator index.
        let mut completed = None;
        loop {
            let size = if level == 0 { leaf } else { leaf + 96 };
            let view = arena.get(node.checked_sub(base)? as usize..)?.get(..size)?;
            let count = short(view, leaf - 6)?;
            let parent = word(view, leaf - 16)?;
            if count > 11 || (parent == 0) != (level == height) {
                return None;
            }
            let item = |index| Item { node, level, index };
            if level == 0 {
                left = left.checked_sub(count as u64)?;
                for index in 0..count {
                    emit(item(index));
                }
            } else {
                let edge = match completed.take() {
                    None => 0,
                    Some(index) if index < count => {
                        left = left.checked_sub(1)?;
                        emit(item(index));
                        index + 1
                    }
                    Some(index) if index == count => count + 1,
                    _ => return None,
                };
                if edge <= count {
                    let child = word(view, leaf + edge * 8)?;
                    let bytes = arena.get(child.checked_sub(base)? as usize..)?;
                    if child == 0
                        || word(bytes, leaf - 16)? != node
                        || short(bytes, leaf - 8)? != edge
                    {
                        return None;
                    }
                    node = child;
                    level -= 1;
                    continue;
                }
            }
            budget = budget.checked_sub(1)?;
            emit(Release {
                address: node,
                bytes: size as u64,
            });
            if parent == 0 {
                return (left == 0).then_some(());
            }
            completed = Some(short(view, leaf - 8)?);
            node = parent;
            level += 1;
        }
    }
}
