//! First conversion at the 64-row registration boundary.
use super::*;
mod branch;
use alloc::vec;

/// Root followed by six leaves in key order. IDs are opaque allocation keys.
pub type Nodes = [u64; 7];

fn validate(ids: &[u64], memory: &Allocations<'_>) -> Result<(), SnapshotError> {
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

/// IDs for the first paired tree write. Each split consumes one extra
/// right sibling only when the selected leaf was full.
#[derive(Clone, Copy)]
pub struct TreeStorage {
    pub address: Nodes,
    pub code: Nodes,
    pub split: [Option<u64>; 2],
    pub copies: Copies,
}

struct Layout {
    leaf: usize,
    parent: usize,
    key: usize,
    value: usize,
    width: usize,
    stride: usize,
}
const ADDRESS: Layout = Layout {
    leaf: 0x458,
    parent: 0x370,
    key: 0x378,
    value: 0,
    width: 20,
    stride: 104,
};
const CODE: Layout = Layout {
    leaf: 0x1f0,
    parent: 0,
    key: 8,
    value: 0x110,
    width: 24,
    stride: 48,
};

impl Layout {
    fn store(&self, node: &mut [u8], i: usize, row: &[u8]) {
        let key = self.key + i * self.width;
        let size = if self.width == 24 { 20 } else { 80 };
        let value = self.value + i * size;
        node[key..key + self.width].copy_from_slice(&row[..self.width]);
        node[value..value + size].copy_from_slice(&row[24..24 + size]);
    }

    // Emit only live fields. Unused storage is zero in the snapshot.
    fn build(
        &self,
        header: &mut [u8],
        memory: &mut BTreeMap<u64, Vec<u8>>,
        ids: Nodes,
        insert: Option<(usize, &[u8], Option<u64>)>,
    ) -> Result<(), SnapshotError> {
        let base = word(header, 8)?;
        let head = word(header, 16)? as usize;
        let cap = word(header, 0)? as usize;
        let ring = memory.remove(&base).ok_or(MissingAllocation)?;
        let mut rows: Vec<_> = (0..64)
            .map(|i| {
                let start = (head + i) % cap * self.stride;
                &ring[start..start + self.stride]
            })
            .collect();
        // Bulk append and final right-edge rotation (0x357672c, 0x3569cda).
        let mut leaves: Vec<_> = ids[1..]
            .iter()
            .copied()
            .zip([11, 11, 11, 11, 10, 5])
            .collect();
        if let Some((rank, row, extra)) = insert {
            rows.insert(rank, row);
            let edge = if rank >= 59 { 5 } else { rank / 12 };
            if edge < 4 {
                // 0x351a364 and 0x34fb57a select an old separator. Its
                // final position also accounts for a new key to its left.
                let left = match rank % 12 {
                    0..=4 | 6 => 5,
                    _ => 6,
                };
                leaves[edge].1 = left;
                leaves.insert(edge + 1, (extra.unwrap(), 11 - left));
            } else {
                leaves[edge].1 += 1;
            }
        }
        let mut root = vec![0; self.leaf + 96];
        root[self.leaf - 2] = (leaves.len() - 1) as u8;
        let mut cursor = 0;
        for (edge, (id, n)) in leaves.into_iter().enumerate() {
            if edge > 0 {
                self.store(&mut root, edge - 1, rows[cursor]);
                cursor += 1;
            }
            let mut leaf = vec![0; self.leaf];
            put(&mut root, self.leaf + 8 * edge, id);
            put(&mut leaf, self.parent, ids[0]);
            leaf[self.leaf - 4] = edge as u8;
            leaf[self.leaf - 2] = n as u8;
            for i in 0..n {
                self.store(&mut leaf, i, rows[cursor]);
                cursor += 1;
            }
            memory.insert(id, leaf);
        }
        debug_assert_eq!(cursor, rows.len());
        memory.insert(ids[0], root);
        put(header, 0, 1 << 63);
        put(header, 8, ids[0]);
        put(header, 16, 1);
        put(header, 24, rows.len() as u64);
        Ok(())
    }
}

/// Register from two valid 64-row deques or retry after a code collision, including early rejections.
/// Only consumed IDs must be fresh. Missing split storage leaves both
/// indexes unchanged. For a collision only address nodes are consumed.
pub fn register_with_trees(
    state: &mut [u8],
    user: Address,
    requested: &str,
    reward: Option<&[u8]>,
    memory: &mut BTreeMap<u64, Vec<u8>>,
    storage: TreeStorage,
) -> Result<Outcome, SnapshotError> {
    let view: Allocations = memory.iter().map(|(&k, v)| (k, v.as_slice())).collect();
    let reply = registration_reply(state, &user, requested, reward, &view)?;
    if reply.error.is_some() {
        return register_at_capacity(state, user, requested, reward, memory, storage.address);
    }
    let (a, b) = state[0xf8..].split_at_mut(32);
    if word(b, 0)? == 1 << 63 || word(a, 24)? != 64 || word(b, 24)? != 64 {
        return Ok(Outcome::NeedsGrowthOrTree);
    }
    if word(a, 8)? == word(b, 8)? {
        return Err(InvalidLayout);
    }
    let Entry::Vacant(y) = code(b, &view, requested)? else {
        return Err(InvalidLayout);
    };
    let TreeStorage {
        address,
        code,
        split,
        copies,
    } = storage;
    let pair = rows(user, requested, 0, copies)?;
    let mut ids = code.to_vec();
    let mut rank = 0;
    let pending = if word(a, 0)? == 1 << 63 {
        let Some(write) = ADDRESS.stage(a, &view, &pair.referrer, split[0], |v| {
            Ok(v[..20].cmp(&user))
        })?
        else {
            return Ok(Outcome::NeedsGrowthOrTree);
        };
        ids.extend(write.extra);
        Some(write)
    } else {
        let Entry::Vacant(x) = referrer(a, &view, &user)? else {
            return Err(InvalidLayout);
        };
        rank = x;
        ids.extend(address);
        if x < 48 {
            let Some(id) = split[0] else {
                return Ok(Outcome::NeedsGrowthOrTree);
            };
            ids.push(id)
        }
        None
    };
    if y < 48 {
        let Some(id) = split[1] else {
            return Ok(Outcome::NeedsGrowthOrTree);
        };
        ids.push(id)
    }
    if !requested.is_empty() {
        ids.extend([copies.key, copies.value]);
    }
    validate(&ids, &view)?;
    if let Some(write) = pending {
        write.apply(a, memory)
    } else {
        ADDRESS.build(a, memory, address, Some((rank, &pair.referrer, split[0])))?;
    }
    CODE.build(b, memory, code, Some((y, &pair.code, split[1])))?;
    if !requested.is_empty() {
        for id in [copies.key, copies.value] {
            memory.insert(id, requested.as_bytes().to_vec());
        }
    }
    Ok(Outcome::Reply(reply))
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
    if word(a, 0)? == 1 << 63
        && word(a, 24)? >= 32
        && (word(b, 0)? != 1 << 63 || word(b, 24)? >= 32)
    {
        return Ok(Outcome::Reply(reply));
    }
    if word(a, 0)? == 1 << 63 || word(b, 0)? == 1 << 63 || word(a, 24)? != 64 || word(b, 24)? != 64
    {
        return Ok(Outcome::NeedsGrowthOrTree);
    }
    if word(a, 8)? == word(b, 8)? {
        return Err(InvalidLayout);
    }
    validate(&address, &view)?;
    ADDRESS.build(a, memory, address, None)?;
    Ok(Outcome::Reply(reply))
}
