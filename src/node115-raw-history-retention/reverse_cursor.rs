//! Safe image adapter for #115's complete borrowed reverse step, 0x514dc20.
//! Native addresses are map IDs, never dereferenced process pointers.
use std::collections::BTreeMap;

pub type Nodes = BTreeMap<u64, Vec<u8>>;
pub type Cursor = [u8; 72];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Tag,
    MissingNode,
    Image,
    Count,
    Edge,
    Parent,
    Cycle,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub node: u64,
    pub slot: usize,
}
impl Entry {
    pub fn key_offset(self) -> usize {
        360 + 8 * self.slot
    }
    pub fn value_offset(self) -> usize {
        32 * self.slot
    }
}
fn q(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn h(b: &[u8], at: usize) -> usize {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap()) as usize
}
fn put(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn node(nodes: &Nodes, id: u64, level: u64) -> Result<&[u8], Error> {
    let b = nodes.get(&id).ok_or(Error::MissingNode)?;
    if id == 0 || b.len() != if level == 0 { 456 } else { 552 } {
        return Err(Error::Image);
    }
    if h(b, 450) > 11 {
        return Err(Error::Count);
    }
    Ok(b)
}
fn descend(nodes: &Nodes, mut id: u64, mut level: u64) -> Result<(u64, usize), Error> {
    if level >= nodes.len() as u64 {
        return Err(Error::Cycle);
    }
    while level != 0 {
        let b = node(nodes, id, level)?;
        let edge = h(b, 450);
        let child = q(b, 456 + edge * 8);
        let c = node(nodes, child, level - 1)?;
        if q(c, 352) != id || h(c, 448) != edge {
            return Err(Error::Parent);
        }
        id = child;
        level -= 1;
    }
    Ok((id, h(node(nodes, id, 0)?, 450)))
}
/// Advance the borrowed back cursor without modifying any node image.
///
/// The first 32 cursor bytes (front state) are preserved. Bytes 32..64 hold
/// native back state: tag, optional node, level/root, edge/height. The last
/// word is the remaining count. Zero remaining returns before inspecting tags.
/// An unset back node uses words +48/+56 as root/height. A set back node uses
/// them as level/edge. A successful step stages a leaf and level zero.
///
/// Preconditions: valid ordered tree, accurate remaining count, and a live
/// borrowed tree. This adapter bounds accesses and rejects broken links; those
/// errors are NOT native error tags. Errors leave the cursor unchanged, unlike
/// native panic paths, which have already decremented remaining. No allocator,
/// panic ABI, tree mutation or ownership transfer is reconstructed here.
pub fn next_back(nodes: &Nodes, cursor: &mut Cursor) -> Result<Option<Entry>, Error> {
    let remaining = q(cursor, 64);
    if remaining == 0 {
        return Ok(None);
    }
    // Native tests only the low dword of the back tag.
    if u32::from_le_bytes(cursor[32..36].try_into().unwrap()) != 1 {
        return Err(Error::Tag);
    }
    let mut id = q(cursor, 40);
    let (mut level, mut edge);
    let initialized = id == 0;
    if initialized {
        (id, edge) = descend(nodes, q(cursor, 48), q(cursor, 56))?;
        level = 0;
    } else {
        level = q(cursor, 48);
        edge = usize::try_from(q(cursor, 56)).map_err(|_| Error::Edge)?;
        if level >= nodes.len() as u64 {
            return Err(Error::Cycle);
        }
        if edge > h(node(nodes, id, level)?, 450) {
            return Err(Error::Edge);
        }
    }
    let mut climbs = 0;
    while edge == 0 {
        let b = node(nodes, id, level)?;
        let parent = q(b, 352);
        if parent == 0 {
            return Err(Error::Parent);
        }
        edge = h(b, 448);
        level += 1;
        climbs += 1;
        if climbs > nodes.len() || level >= nodes.len() as u64 {
            return Err(Error::Cycle);
        }
        let p = node(nodes, parent, level)?;
        if edge > h(p, 450) || q(p, 456 + edge * 8) != id {
            return Err(Error::Parent);
        }
        id = parent;
    }
    let result = Entry {
        node: id,
        slot: edge - 1,
    };
    let (next_id, next_edge) = if level == 0 {
        (id, edge - 1)
    } else {
        let b = node(nodes, id, level)?;
        let child = q(b, 456 + (edge - 1) * 8);
        let c = node(nodes, child, level - 1)?;
        if q(c, 352) != id || h(c, 448) != edge - 1 {
            return Err(Error::Parent);
        }
        descend(nodes, child, level - 1)?
    };
    put(cursor, 64, remaining - 1);
    if initialized {
        put(cursor, 32, 1);
    }
    put(cursor, 40, next_id);
    put(cursor, 48, 0);
    put(cursor, 56, next_edge as u64);
    Ok(Some(result))
}
