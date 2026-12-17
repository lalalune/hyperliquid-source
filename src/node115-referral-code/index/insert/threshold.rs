//! First conversion at the 64-row registration boundary.
use super::*;
use alloc::vec;

/// Root followed by six leaves in key order. IDs are opaque allocation keys.
pub type Nodes = [u64; 7];

fn validate(ids: &Nodes, memory: &Allocations<'_>) -> Result<(), SnapshotError> {
    for (i, id) in ids.iter().enumerate() {
        if *id == 0 || memory.contains_key(id) || ids[..i].contains(id) {
            return Err(InvalidLayout);
        }
    }
    Ok(())
}

fn put(node: &mut [u8], at: usize, id: u64) {
    node[at..at + 8].copy_from_slice(&id.to_le_bytes());
}

fn address_tree(
    header: &mut [u8],
    memory: &mut BTreeMap<u64, Vec<u8>>,
    ids: Nodes,
) -> Result<(), SnapshotError> {
    let base = word(header, 8)?;
    let head = word(header, 16)? as usize;
    let cap = word(header, 0)? as usize;
    // The preceding vacant lookup checked the complete ring extent.
    let ring = memory.remove(&base).ok_or(MissingAllocation)?;
    let mut root = vec![0; 0x4b8];
    root[0x456] = 5;
    let mut rows = (0..64).map(|i| {
        let offset = ((head + i) % cap) * 104;
        &ring[offset..offset + 104]
    });
    let store = |dst: &mut [u8], i: usize, row: &[u8]| {
        dst[80 * i..80 * i + 80].copy_from_slice(&row[24..]);
        let key = 0x378 + 20 * i;
        dst[key..key + 20].copy_from_slice(&row[..20]);
    };
    // Bulk append fills 11 per leaf, promoting the next row. Right-edge
    // repair rotates the last separator to lift the final leaf from 4 to 5.
    for (edge, n) in [11, 11, 11, 11, 10, 5].into_iter().enumerate() {
        let mut leaf = vec![0; 0x458];
        put(&mut root, 0x458 + 8 * edge, ids[edge + 1]);
        put(&mut leaf, 0x370, ids[0]);
        leaf[0x454] = edge as u8;
        leaf[0x456] = n as u8;
        for i in 0..n {
            store(&mut leaf, i, rows.next().unwrap());
        }
        if edge < 5 {
            store(&mut root, edge, rows.next().unwrap());
        }
        memory.insert(ids[edge + 1], leaf);
    }
    memory.insert(ids[0], root);
    put(header, 0, 1 << 63);
    put(header, 8, ids[0]);
    put(header, 16, 1);
    Ok(())
}

/// Apply the address conversion even on a later code collision. For a
/// consistent pair of 64-row deques, supply fresh IDs for the address tree.
/// Unsupported accepted writes and invalid IDs leave both indexes intact.
pub fn register_at_capacity(
    state: &mut [u8],
    user: Address,
    requested: &str,
    reward: Option<&[u8]>,
    memory: &mut BTreeMap<u64, Vec<u8>>,
    address: Nodes,
) -> Result<Outcome, SnapshotError> {
    let view: Allocations = memory.iter().map(|(&k, v)| (k, v.as_slice())).collect();
    let reply = registration_reply(state, &user, requested, reward, &view)?;
    match reply.error {
        Some(e) if e == crate::Status::CodeTaken as u16 => (),
        Some(_) => return Ok(Outcome::Reply(reply)),
        None => return Ok(Outcome::NeedsGrowthOrTree),
    }
    let (a, b) = state[0xf8..].split_at_mut(32);
    if word(a, 0)? == 1 << 63 || word(b, 0)? == 1 << 63 || word(a, 24)? != 64 || word(b, 24)? != 64
    {
        return Ok(Outcome::NeedsGrowthOrTree);
    }
    if word(a, 8)? == word(b, 8)? {
        return Err(InvalidLayout);
    }
    validate(&address, &view)?;
    address_tree(a, memory, address)?;
    Ok(Outcome::Reply(reply))
}
