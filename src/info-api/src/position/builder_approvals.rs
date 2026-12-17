//! Immutable approval snapshot for the two #115 builder queries.
use super::{account::probe, context::word, CallerStop};
use crate::handler::InfoStateSnapshot;
use std::collections::{BTreeMap, BTreeSet};
use CallerStop::{AccountIndex, ContextSnapshot};

type Address = [u8; 20];

impl InfoStateSnapshot {
    /// Replace both approval indices with exactly the requested owners' entries.
    /// Resolve absolute pointers in one immutable #115 reader snapshot. Fee words
    /// are raw u64 values. A malformed reachable record leaves both indices intact.
    pub fn load_builder_approvals<'a>(
        &mut self,
        reader: &[u8],
        users: impl IntoIterator<Item = [u8; 20]>,
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
    ) -> Result<(), CallerStop> {
        // 0x2a4e4c4 and 0x2ef4058 add 0x1348 + 0xb0.
        // 0x2a43efb reaches the same table with a single addition.
        let read = |ptr| if ptr == 0 { None } else { resolve(ptr) };
        let state = read(word(reader, 0xb00)?).ok_or(ContextSnapshot)?;
        let table = state.get(0x13f8..).ok_or(ContextSnapshot)?;
        let count = word(table, 16)?;
        let mut entries = BTreeMap::new();
        let mut builders = BTreeSet::new();
        for user in users {
            // 0x2eeae10 tests the sole row directly before the grouped probe.
            let row = match count {
                0 => None,
                1 => {
                    let row = read(word(table, 8)?).ok_or(ContextSnapshot)?;
                    (row.get(0xe8..0xfc).ok_or(ContextSnapshot)? == user).then_some(row)
                }
                _ => probe::<256, 232>(table, &user, &read)?,
            };
            if let Some(row) = row {
                visit(&row[0x80..], &read, |key, fee| {
                    entries.insert((user, key), fee);
                    builders.insert(key);
                })?;
            }
        }
        self.max_builder_fees = entries;
        self.approved_builders = builders.into_iter().collect();
        Ok(())
    }
}

// 0x2ef4050 builds an iterator over two spans or the tree rooted at +8.
fn visit<'a>(
    map: &[u8],
    read: &impl Fn(u64) -> Option<&'a [u8]>,
    mut put: impl FnMut(Address, u64),
) -> Result<(), CallerStop> {
    let cap = word(map, 0)?;
    let ptr = word(map, 8)?;
    let head = word(map, 16)?;
    let count = word(map, 24)?;
    let mut left = count;
    let mut previous = None;
    let mut emit = |key: Address, fee| {
        if left == 0 || previous.is_some_and(|prev| prev >= key) {
            return Err(AccountIndex);
        }
        previous = Some(key);
        left -= 1;
        put(key, fee);
        Ok(())
    };
    if cap == 1 << 63 {
        if ptr != 0 {
            // A valid tree branches at least twice at every interior level.
            if head >= 64 {
                return Err(AccountIndex);
            }
            walk(ptr, head, None, read, &mut emit)?;
        }
    } else if count != 0 {
        if count > cap || head >= cap {
            return Err(AccountIndex);
        }
        let rows = read(ptr)
            .ok_or(ContextSnapshot)?
            .as_chunks::<32>()
            .0
            .get(..cap as usize)
            .ok_or(ContextSnapshot)?;
        let (before, after) = rows.split_at(head as usize);
        for row in after.iter().chain(before).take(count as usize) {
            // Key projection 0x2ee555d, fee word 0x2a4423a.
            emit(*row.first_chunk().unwrap(), word(row, 24)?)?;
        }
    }
    if left != 0 {
        return Err(AccountIndex);
    }
    Ok(())
}

// Reproduce the in-order sequence of 0x2f07b70. Check parent/edge links
// on descent instead of exposing a mutable native cursor.
fn walk<'a>(
    ptr: u64,
    height: u64,
    parent: Option<(u64, usize)>,
    read: &impl Fn(u64) -> Option<&'a [u8]>,
    emit: &mut impl FnMut(Address, u64) -> Result<(), CallerStop>,
) -> Result<(), CallerStop> {
    let node = read(ptr).ok_or(ContextSnapshot)?;
    let field = |off| {
        let pair = node.get(off..off + 2).ok_or(ContextSnapshot)?;
        Ok::<_, CallerStop>(u16::from_le_bytes(pair.try_into().unwrap()) as usize)
    };
    let len = field(0x13e)?;
    if len > 11 || (len == 0 && (height != 0 || parent.is_some())) {
        return Err(AccountIndex);
    }
    if word(node, 0)? != parent.map_or(0, |p| p.0)
        || parent.is_some_and(|p| field(0x13c) != Ok(p.1))
    {
        return Err(AccountIndex);
    }
    for i in 0..=len {
        if height != 0 {
            let edge = word(node, 0x140 + i * 8)?;
            walk(edge, height - 1, Some((ptr, i)), read, emit)?;
        }
        if i < len {
            let key = node[0x60 + i * 20..].first_chunk().ok_or(ContextSnapshot)?;
            emit(*key, word(node, 8 + i * 8)?)?;
        }
    }
    Ok(())
}
