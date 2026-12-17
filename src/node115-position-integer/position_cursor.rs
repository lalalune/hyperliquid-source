//! Forward position iterator (#115 0x238ddb0). Synthetic addresses refer
//! to immutable node images. Words 4..8 (back cursor) are preserved.
use std::collections::BTreeMap;
pub type Nodes = BTreeMap<u64, Vec<u8>>;
pub type State = [u64; 9];

#[derive(Debug, PartialEq)]
pub enum Stop {
    Tag,
    PastRoot,
    // Local snapshot errors, without assigning native failure semantics.
    Image,
}

fn read<const N: usize>(node: &[u8], offset: usize) -> Result<[u8; N], Stop> {
    node.get(offset..offset + N)
        .ok_or(Stop::Image)
        .map(|b| b.try_into().unwrap())
}

fn image(nodes: &Nodes, addr: u64) -> Result<&[u8], Stop> {
    nodes.get(&addr).map(Vec::as_slice).ok_or(Stop::Image)
}

fn descend(nodes: &Nodes, mut addr: u64, height: u64) -> Result<u64, Stop> {
    if height > nodes.len() as u64 {
        return Err(Stop::Image);
    }
    for _ in 0..height {
        addr = u64::from_le_bytes(read(image(nodes, addr)?, 808)?);
    }
    Ok(addr)
}

/// Return key and the consumed prefix of its 64-byte value. Stop is terminal.
pub fn advance(state: &mut State, nodes: &Nodes) -> Result<Option<(u64, [u8; 60])>, Stop> {
    if state[8] == 0 {
        return Ok(None);
    }
    state[8] -= 1;
    if state[0] as u32 != 1 {
        return Err(Stop::Tag);
    }
    if state[1] == 0 {
        let leaf = descend(nodes, state[2], state[3])?;
        state[..4].copy_from_slice(&[1, leaf, 0, 0]);
    }
    let (mut addr, mut height, mut index) = (state[1], state[2], state[3]);
    for _ in 0..=nodes.len() {
        let node = image(nodes, addr)?;
        let len = u16::from_le_bytes(read(node, 802)?) as u64;
        if len > 11 {
            return Err(Stop::Image);
        }
        if index >= len {
            addr = u64::from_le_bytes(read(node, 704)?);
            if addr == 0 {
                return Err(Stop::PastRoot);
            }
            index = u16::from_le_bytes(read(node, 800)?) as u64;
            height = height.checked_add(1).ok_or(Stop::Image)?;
            continue;
        }
        let i = index as usize;
        let key = u64::from_le_bytes(read(node, 712 + 8 * i)?);
        let value = read(node, 64 * i)?;
        let next = if height == 0 {
            [addr, 0, index + 1]
        } else {
            let right = u64::from_le_bytes(read(node, 816 + 8 * i)?);
            [descend(nodes, right, height - 1)?, 0, 0]
        };
        state[1..4].copy_from_slice(&next);
        return Ok(Some((key, value)));
    }
    Err(Stop::Image)
}
