//! Exchange spot account selection at 0x5588a85, including the eager
//! default access. Only the first balance collection is projected.
use crate::{spot::Spot, transfer::Account};
use std::{collections::VecDeque, sync::LazyLock};

/// Borrowed view of the map at +0x3f0. Each native 112-byte entry has
/// its value first and its 20-byte key at +88.
pub struct Accounts<'a> {
    pub entries: &'a [(Account, Spot<'a>)],
    /// Include the native trailing control bytes for unaligned groups.
    pub controls: &'a [u8],
    /// Logical bucket i lives at controls - 8*(i+1) in the target.
    pub indices: &'a [usize],
}

impl Accounts<'_> {
    /// Requires a valid table with power-of-two bucket count and an empty
    /// slot. The hash callback uses the map's own state (+56, +64).
    fn find(&self, key: &Account, hash: impl FnOnce(&Account) -> u64) -> Option<&Spot<'_>> {
        match self.entries {
            [] => return None,
            [(only, value)] => return (only == key).then_some(value),
            _ => {}
        }
        let h = hash(key);
        let tag = (h >> 57) as u8;
        let mask = self.indices.len() - 1;
        let mut start = h as usize & mask;
        let mut stride = 0;
        for _ in 0..self.indices.len().div_ceil(16) {
            let group = &self.controls[start..start + 16];
            for (lane, &ctrl) in group.iter().enumerate() {
                if ctrl == tag {
                    let i = self.indices[(start + lane) & mask];
                    let (candidate, value) = &self.entries[i];
                    if candidate == key {
                        return Some(value);
                    }
                }
            }
            if group.contains(&0xff) {
                return None;
            }
            stride += 16;
            start = (start + stride) & mask;
        }
        panic!("spot account table has no terminating group")
    }

    /// Supplies amount::available's spot callback. The lazy value is
    /// forced after lookup even when the account exists.
    pub fn pair(
        &self,
        key: &Account,
        token: u64,
        hash: impl FnOnce(&Account) -> u64,
    ) -> Option<[u64; 2]> {
        static EMPTY: LazyLock<VecDeque<[u64; 4]>> = LazyLock::new(VecDeque::new);
        let hit = self.find(key, hash);
        let default = Spot::Deque(LazyLock::force(&EMPTY));
        hit.unwrap_or(&default).pair(token)
    }
}
