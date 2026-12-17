//! Static snapshot of the selector called from #115 0x2f0642b.
use super::{caller::project_with_rows, descriptor::selected_rows, CallerStop, PositionScan};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionStop {
    Initialization,
    Diagnostic,
    Snapshot,
    Tree,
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
            return Err(Tree);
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
        project_with_rows(position, asset, group, marks, assets, helper, |key| {
            let selected = self.select(key, &resolve).map_err(CallerStop::Selection)?;
            selected_rows(selected, resolve).map_err(CallerStop::Tier)
        })
    }
}

fn output(address: u64, value: &[u8]) -> Result<[u64; 4], SelectionStop> {
    address.checked_add(63).ok_or(SelectionStop::Snapshot)?;
    let word = |i| u64::from_le_bytes(value[i..i + 8].try_into().unwrap());
    Ok([word(8), word(16), address + 24, word(56)])
}
