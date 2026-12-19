//! Admission before the vote-store lookup at #115 0x368bca7.
use super::{EpochLookup, InvalidView, word};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// The caller sends status 0x9b to 0x36dae30.
    MissingEpoch,
    NonMember,
    Member,
}

impl EpochLookup<'_> {
    /// Check a validator key in the selected active epoch. A missing member
    /// skips insertion silently. Requires sorted ring spans or a valid B-tree.
    pub fn admit<'a>(
        &self,
        key: &[u8; 32],
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
    ) -> Result<Admission, InvalidView> {
        use Admission::*;
        let Self::Selected { members: map, .. } = self else {
            return Ok(MissingEpoch);
        };
        let bounds = InvalidView::Bounds;
        let storage = |ptr| {
            if ptr == 0 {
                Err(bounds)
            } else {
                resolve(ptr).ok_or(bounds)
            }
        };
        let cap = word(*map, 0);
        let mut address = word(*map, 8);
        let mut position = word(*map, 16);
        if cap == 1 << 63 {
            if address == 0 {
                return Ok(NonMember);
            }
            if position > 64 {
                return Err(bounds);
            }
            loop {
                let node = storage(address)?;
                let count =
                    u16::from_le_bytes(node.get(0x482..0x484).ok_or(bounds)?.try_into().unwrap())
                        as usize;
                if count > 11 {
                    return Err(bounds);
                }
                let keys = node[..count * 32].as_chunks::<32>().0;
                let edge = match keys.binary_search(key) {
                    Ok(_) => return Ok(Member),
                    Err(i) => i,
                };
                if position == 0 {
                    return Ok(NonMember);
                }
                position -= 1;
                let offset = 0x488 + edge * 8;
                address = word(node.get(..offset + 8).ok_or(bounds)?, offset);
            }
        }
        let live = word(*map, 24);
        if live == 0 {
            return Ok(NonMember);
        }
        let start = position.checked_sub(cap).unwrap_or(position);
        if live > cap || start >= cap {
            return Err(bounds);
        }
        let size = usize::try_from(cap)
            .map_err(|_| bounds)?
            .checked_mul(104)
            .ok_or(bounds)?;
        let rows = storage(address)?
            .get(..size)
            .ok_or(bounds)?
            .as_chunks::<104>()
            .0;
        let (front, back) = rows.split_at(start as usize);
        let first = back.len().min(live as usize);
        let wrapped = &front[..live as usize - first];
        let span = if wrapped
            .first()
            .is_some_and(|row| &row[..32] <= key.as_slice())
        {
            wrapped
        } else {
            &back[..first]
        };
        Ok(if span.binary_search_by(|row| row[..32].cmp(key)).is_ok() {
            Member
        } else {
            NonMember
        })
    }
}

#[test]
fn invalid_member_storage_is_distinct_from_nonmembership() {
    let mut bytes = [0; 0x484];
    let check = |fields: [u64; 4], storage: &[u8]| {
        let mut members = [0; 48];
        for (slot, value) in members.chunks_exact_mut(8).zip(fields) {
            slot.copy_from_slice(&value.to_le_bytes());
        }
        EpochLookup::Selected {
            epoch: 77,
            members: &members,
        }
        .admit(&[0; 32], |_| Some(storage))
    };
    let bad = Err(InvalidView::Bounds);
    assert_eq!(check([1, 1, 0, 1], &bytes[..103]), bad);
    assert_eq!(check([1, 1, 0, 2], &bytes), bad);
    assert_eq!(check([1, 0, 0, 1], &bytes), bad);
    assert_eq!(check([1 << 63, 1, 1, 1], &bytes), bad);
    bytes[0x482] = 12;
    assert_eq!(check([1 << 63, 1, 0, 12], &bytes), bad);
}

impl EpochLookup<'_> {
    /// Scan every selected validator's twenty-byte signer, as in #115
    /// 0x36c8430. This is distinct from admission by the 32-byte validator key.
    /// Requires valid native ring/tree invariants and a stable resolver.
    /// Bounds is a local view error, not a recovered native error status.
    pub fn contains_signer<'a>(
        &self,
        signer: &[u8; 20],
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
    ) -> Result<bool, InvalidView> {
        let Self::Selected { members: map, .. } = self else {
            return Ok(false);
        };
        let bounds = InvalidView::Bounds;
        let storage = |address| {
            if address == 0 {
                Err(bounds)
            } else {
                resolve(address).ok_or(bounds)
            }
        };
        let capacity = word(*map, 0);
        let root = word(*map, 8);
        let position = word(*map, 16);
        let mut remaining = word(*map, 24);
        let mut found = false;
        if capacity != 1 << 63 {
            if remaining == 0 {
                return Ok(false);
            }
            let head = position.checked_sub(capacity).unwrap_or(position);
            if remaining > capacity || head >= capacity {
                return Err(bounds);
            }
            let bytes = usize::try_from(capacity)
                .ok()
                .and_then(|n| n.checked_mul(104))
                .ok_or(bounds)?;
            let rows = storage(root)?.get(..bytes).ok_or(bounds)?;
            let mut slot = head as usize;
            while remaining != 0 {
                let start = slot * 104 + 64;
                found |= rows[start..start + 20] == signer[..];
                remaining -= 1;
                slot += 1;
                if slot == capacity as usize {
                    slot = 0;
                }
            }
            return Ok(found);
        }
        // A null root suppresses the length, as at 0x36c8594..0x36c859d.
        if root == 0 || remaining == 0 {
            return Ok(false);
        }
        let mut addr = root;
        let mut node = storage(addr)?;
        let mut height = position;
        let mut slot = 0usize;
        let mut path = [(0u64, 0usize); 64];
        let mut depth = 0usize;
        // Descend the left edge to the first leaf. A valid usize-sized tree
        // cannot exceed this height; the cap is a local view precondition.
        if height > 64 {
            return Err(bounds);
        }
        while height != 0 {
            let next = word(node.get(..0x490).ok_or(bounds)?, 0x488);
            path[depth] = (addr, 0);
            depth += 1;
            addr = next;
            node = storage(addr)?;
            height -= 1;
        }
        loop {
            let count =
                u16::from_le_bytes(node.get(0x482..0x484).ok_or(bounds)?.try_into().unwrap())
                    as usize;
            if count > 11 || slot > count {
                return Err(bounds);
            }
            if slot == count {
                // Exhausted leaf/subtree: the parent edge index is the next
                // parent value. It is not the index plus one.
                if depth == 0 {
                    return Err(bounds);
                }
                depth -= 1;
                let (expected_parent, expected_slot) = path[depth];
                let parent = word(node.get(..0x168).ok_or(bounds)?, 0x160);
                slot = u16::from_le_bytes(node[0x480..0x482].try_into().unwrap()) as usize;
                if parent != expected_parent || slot != expected_slot {
                    return Err(bounds);
                }
                addr = parent;
                node = storage(addr)?;
                height += 1;
                continue;
            }
            let start = 0x168 + slot * 72 + 32;
            found |= node.get(start..start + 20).ok_or(bounds)? == signer;
            remaining -= 1;
            if remaining == 0 {
                return Ok(found);
            }
            slot += 1;
            if height != 0 {
                let edge = 0x488 + slot * 8;
                let next = word(node.get(..edge + 8).ok_or(bounds)?, edge);
                path[depth] = (addr, slot);
                depth += 1;
                addr = next;
                node = storage(addr)?;
                height -= 1;
                while height != 0 {
                    let next = word(node.get(..0x490).ok_or(bounds)?, 0x488);
                    path[depth] = (addr, 0);
                    depth += 1;
                    addr = next;
                    node = storage(addr)?;
                    height -= 1;
                }
                slot = 0;
            }
        }
    }
}
