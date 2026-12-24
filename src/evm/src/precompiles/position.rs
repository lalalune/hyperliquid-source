//! Position snapshots for 0x0800 and 0x0813. ELF VAs are for node #115.
//! RE-011-i3918-pair23-A-position-lookup.

use super::SpotSnapshot;
use crate::core_writer_gate::sip13;

const TREE: u64 = 1 << 63;

// 0x42051d0 and 0x3c43150 use 64-byte values, with different key widths.
#[derive(Clone, Copy)]
enum Key {
    Asset(u64),
    Table(u32),
}

impl Key {
    fn compare(
        self,
        snapshot: &SpotSnapshot<'_>,
        at: u64,
        offset: usize,
    ) -> Option<std::cmp::Ordering> {
        Some(match self {
            Self::Asset(asset) => snapshot.word(at, offset)?.cmp(&asset),
            Self::Table(id) => u32::from_le_bytes(snapshot.read(at, offset)?).cmp(&id),
        })
    }
}

impl SpotSnapshot<'_> {
    // Outer None means malformed or incomplete. Inner None delegates only
    // when an older projection omits the users index or the market vector.
    pub(super) fn position_record(
        &self,
        row: u64,
        address: [u8; 20],
        asset: u64,
    ) -> Option<Option<[u8; 64]>> {
        let count = self.word(row, 0x70)?;
        let user = if count == 0 {
            None
        } else {
            // 0x38bec7f passes row+0x60 to 0x4716be0. The 0x98-byte
            // bucket starts with the user state and ends with its address.
            let rows = self.word(row, 0x68)?;
            let matches = |index: u64| {
                if rows == 0 || index >= count {
                    return None;
                }
                let user = rows.checked_add(index.checked_mul(0x98)?)?;
                Some((self.read::<20>(user, 0x80)? == address).then_some(user))
            };
            if count == 1 {
                matches(0)?
            } else {
                let ctrl = self.word(row, 0x78)?;
                let mask = self.word(row, 0x80)?;
                if ctrl == 0 && mask == 0 {
                    return Some(None);
                }
                let hash = sip13(self.word(row, 0x98)?, self.word(row, 0xa0)?, &address);
                self.probe_index(ctrl, mask, hash, matches)?
            }
        };
        if let Some(user) = user {
            if let Some(record) = self.position_value(user, Key::Asset(asset))? {
                return Some(Some(self.read(record, 0)?));
            }
        }
        // The LazyLock default user (0x44e9f40) has an empty position
        // deque. A missing account therefore takes the same default path.
        self.default_position(row, asset)
    }

    fn position_value(&self, map: u64, key: Key) -> Option<Option<u64>> {
        let capacity = self.word(map, 0)?;
        if capacity != TREE {
            return self.ring_value(map, capacity, key);
        }
        let mut node = self.word(map, 8)?;
        if node == 0 {
            return Some(None);
        }
        let mut height = self.word(map, 16)?;
        if height >= 64 {
            return None;
        }
        // 0x4205210, 0x3c431ae. Eleven values precede the parent
        // pointer and keys. Only internal nodes have child pointers.
        let (width, length, edges) = match key {
            Key::Asset(_) => (8, 0x322, 0x328),
            Key::Table(_) => (4, 0x2f6, 0x2f8),
        };
        loop {
            let len = usize::from(u16::from_le_bytes(self.read(node, length)?));
            if len > 11 {
                return None;
            }
            let mut i = 0;
            while i < len {
                match key.compare(self, node, 0x2c8 + width * i)? {
                    std::cmp::Ordering::Equal => {
                        return Some(Some(node.checked_add((i * 64) as u64)?))
                    }
                    std::cmp::Ordering::Greater => break,
                    std::cmp::Ordering::Less => i += 1,
                }
            }
            if height == 0 {
                return Some(None);
            }
            node = self.word(node, edges + 8 * i)?;
            height -= 1;
        }
    }

    // 0x455cb20 and 0x4556c50 select one physical slice before
    // binary search. Reading unvisited records would require bytes
    // that may be absent from an otherwise sufficient capture.
    fn ring_value(&self, map: u64, capacity: u64, key: Key) -> Option<Option<u64>> {
        let len = self.word(map, 24)?;
        if len == 0 {
            return Some(None);
        }
        let data = self.word(map, 8)?;
        let head = self.word(map, 16)?;
        if data == 0 || head >= capacity || len > capacity || capacity > i64::MAX as u64 / 72 {
            return None;
        }
        let entry = |i: u64| data.checked_add(72 * i);
        let mut start = head;
        let mut size = len;
        if len > capacity - head {
            match key.compare(self, data, 0)? {
                std::cmp::Ordering::Equal => return Some(Some(data.checked_add(8)?)),
                std::cmp::Ordering::Greater => size = capacity - head,
                std::cmp::Ordering::Less => {
                    start = 0;
                    size = len - (capacity - head);
                }
            }
        }
        while size > 1 {
            let half = size / 2;
            let mid = start + half;
            if !key.compare(self, entry(mid)?, 0)?.is_gt() {
                start = mid;
            }
            size -= half;
        }
        let at = entry(start)?;
        if key.compare(self, at, 0)?.is_eq() {
            return Some(Some(at.checked_add(8)?));
        }
        Some(None)
    }

    // 0x42052bf -> 0x420adb0. The caller already checked the market
    // count. Only the leverage and isolated flag survive projection.
    fn default_position(&self, row: u64, asset: u64) -> Option<Option<[u8; 64]>> {
        let markets = self.word(row, 8)?;
        if markets == 0 {
            return Some(None);
        }
        if self.word(row, 0x50)? != asset / 10_000 {
            return None;
        }
        let info = markets.checked_add(32 * (asset % 10_000))?;
        let table = u32::from_le_bytes(self.read(info, 0x18)?);
        let isolated = self.read::<1>(info, 0x1c)?[0] != 0;
        // 0x3c4315d selects the built-in maps initialized at 0x38dfb50.
        // Slot zero stays empty, the remaining selected slots have one tier.
        let leverage = match table {
            0 => 3,
            1..=49 => table as u8,
            _ => {
                let table = self.position_value(row.checked_add(0x30)?, Key::Table(table))??;
                self.first_leverage(table.checked_add(0x18)?)?
            }
        };
        let mut record = [0; 64];
        record[0] = u8::from(isolated);
        record[4] = leverage.min(20);
        Some(Some(record))
    }

    // 0x420ae12 reads the first tier, or falls back to three on an
    // empty map. The comparison at 0x420aee4 uses the low byte.
    fn first_leverage(&self, tiers: u64) -> Option<u8> {
        let capacity = self.word(tiers, 0)?;
        let first = if capacity == TREE {
            let mut node = self.word(tiers, 8)?;
            if node == 0 {
                return Some(3);
            }
            let height = self.word(tiers, 16)?;
            if height >= 64 {
                return None;
            }
            for _ in 0..height {
                node = self.word(node, 0x1c8)?;
            }
            match u16::from_le_bytes(self.read(node, 0x1c2)?) {
                0 => return Some(3),
                1..=11 => node,
                _ => return None,
            }
        } else {
            let len = self.word(tiers, 24)?;
            if len == 0 {
                return Some(3);
            }
            let data = self.word(tiers, 8)?;
            let head = self.word(tiers, 16)?;
            if data == 0 || head >= capacity || len > capacity || capacity > i64::MAX as u64 / 40 {
                return None;
            }
            data.checked_add(40 * head + 8)?
        };
        Some(u32::from_le_bytes(self.read(first, 0x18)?) as u8)
    }
}
