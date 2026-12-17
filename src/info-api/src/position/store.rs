//! Static snapshot of the selector called from #115 0x2f0642b.
use super::{caller::project_with_rows, descriptor::selected_rows, CallerStop, PositionScan};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionStop {
    Initialization,
    Diagnostic,
    Snapshot,
}

/// Addresses use the same coordinate system as the byte resolver.
/// Supply the relocated 0x64fb8f0 base and the guard at 0x64fd8f0.
pub struct TierStore<'a> {
    pub context: &'a [u8; 96],
    pub builtin_base: u64,
    pub guard: u32,
}

impl TierStore<'_> {
    /// Four output words at 0x3c43282. Assumes sorted unique live keys.
    /// A diagnostic is the boundary at 0x3c432e7, not a predicted return.
    pub fn select<'a>(
        &self,
        key: u32,
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
    ) -> Result<[u64; 4], SelectionStop> {
        use SelectionStop::*;
        let word = |i| u64::from_le_bytes(self.context[i..i + 8].try_into().unwrap());
        if key < 50 {
            if self.guard != 0 {
                return Err(Initialization);
            }
            let descriptor = self
                .builtin_base
                .checked_add(32 * u64::from(key))
                .ok_or(Snapshot)?;
            return Ok([1, 0, descriptor, word(88)]);
        }
        let capacity = word(48);
        if capacity == 1 << 63 {
            return tree_selection(key, word(56), word(64), resolve);
        }
        let count = word(72);
        if count == 0 {
            return Err(Diagnostic);
        }
        let head = word(64);
        if count > capacity || head >= capacity {
            return Err(Snapshot);
        }
        let base = word(56);
        let slots = resolve(base)
            .and_then(|data| data.as_chunks::<72>().0.get(..capacity as usize))
            .ok_or(Snapshot)?;
        let (prefix, tail) = slots.split_at(head as usize);
        let first = tail.len().min(count as usize);
        let second = &prefix[..count as usize - first];
        let id = |slot: &[u8; 72]| u32::from_le_bytes(slot[..4].try_into().unwrap());
        let (start, run) = if second.first().is_some_and(|s| id(s) <= key) {
            (0, second)
        } else {
            (head as usize, &tail[..first])
        };
        let index = start + run.binary_search_by_key(&key, id).map_err(|_| Diagnostic)?;
        let address = base.checked_add((index * 72 + 8) as u64).ok_or(Snapshot)?;
        output(address, &slots[index][8..])
    }

    /// Resolve the selector only when the position reaches the enabled scan.
    /// The resolver returns bytes starting at each requested address, including
    /// interior descriptor addresses. No process pointers are dereferenced.
    #[allow(clippy::too_many_arguments)] // Retain the caller's independent inputs.
    pub fn project<'a>(
        &self,
        position: &[u8; 60],
        asset: u64,
        group: u64,
        marks: &[[u8; 96]],
        assets: &[[u8; 32]],
        helper: Option<(i64, i64)>,
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
    ) -> Result<Option<PositionScan>, CallerStop> {
        project_with_rows(
            position,
            asset,
            group,
            marks,
            assets,
            helper.map(|pair| move || Ok(pair)),
            |key| {
                let selected = self.select(key, &resolve).map_err(CallerStop::Selection)?;
                selected_rows(selected, resolve).map_err(CallerStop::Tier)
            },
        )
    }
}

fn output(address: u64, value: &[u8]) -> Result<[u64; 4], SelectionStop> {
    address.checked_add(63).ok_or(SelectionStop::Snapshot)?;
    let word = |i| u64::from_le_bytes(value[i..i + 8].try_into().unwrap());
    Ok([word(8), word(16), address + 24, word(56)])
}

/// Only the search path is required. Outer table IDs are u32 keys with
/// 64-byte values, distinct from the u64 tier keys inside each descriptor.
fn tree_selection<'a>(
    key: u32,
    mut address: u64,
    mut height: u64,
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<[u64; 4], SelectionStop> {
    use SelectionStop::*;
    if address == 0 {
        return Err(Diagnostic);
    }
    // At least two children per internal node in a valid balanced tree.
    // Bound traversal on damaged snapshots even if a child points to itself.
    if height >= u64::BITS.into() {
        return Err(Snapshot);
    }
    let mut path = Vec::new();
    loop {
        if address == 0 || path.contains(&address) {
            return Err(Snapshot);
        }
        path.push(address);
        let node = resolve(address)
            .filter(|n| n.len() >= 0x2f8)
            .ok_or(Snapshot)?;
        let count = u16::from_le_bytes([node[0x2f6], node[0x2f7]]) as usize;
        if count > 11 {
            return Err(Snapshot);
        }
        let mut edge = 0;
        for bytes in node[0x2c8..0x2c8 + count * 4].chunks_exact(4) {
            let id = u32::from_le_bytes(bytes.try_into().unwrap());
            if id == key {
                let start = edge * 64;
                return output(
                    address.checked_add(start as u64).ok_or(Snapshot)?,
                    &node[start..start + 64],
                );
            }
            if id > key {
                break;
            }
            edge += 1;
        }
        height = height.checked_sub(1).ok_or(Diagnostic)?;
        let child = 0x2f8 + edge * 8;
        address = u64::from_le_bytes(
            node.get(child..child + 8)
                .ok_or(Snapshot)?
                .try_into()
                .unwrap(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_separator_and_rightmost_child() {
        let mut context = [0; 96];
        context[48..56].copy_from_slice(&i64::MIN.to_le_bytes());
        context[56] = 8;
        context[64] = 1;
        let store = TierStore {
            context: &context,
            builtin_base: 0x64fb8f0,
            guard: 3,
        };
        let mut root = [0; 0x308];
        root[0x2f6] = 1;
        root[0x2c8..0x2cc].copy_from_slice(&(1u32 << 31).to_le_bytes());
        root[0x300] = 16;
        let mut leaf = [0; 0x2f8];
        leaf[0x2f6] = 1;
        leaf[0x2c8..0x2cc].copy_from_slice(&u32::MAX.to_le_bytes());
        leaf[56] = 77;
        let resolve = |a| match a {
            8 => Some(root.as_slice()),
            16 => Some(leaf.as_slice()),
            _ => None,
        };
        assert_eq!(store.select(1 << 31, resolve), Ok([0, 0, 32, 0]));
        assert_eq!(store.select(u32::MAX, resolve), Ok([0, 0, 40, 77]));
        assert_eq!(
            store.select(u32::MAX - 1, resolve),
            Err(SelectionStop::Diagnostic)
        );
        assert_eq!(store.select(50, resolve), Err(SelectionStop::Snapshot));
        assert_eq!(
            store.select(49, resolve),
            Err(SelectionStop::Initialization)
        );
    }
}
