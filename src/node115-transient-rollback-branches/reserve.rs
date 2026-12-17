//! #115 outer address table reserve at 0x5be16e0.
use super::{
    Guard,
    compact::{available, write_tag},
    release::{SizedRelease, slot_release},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plan {
    Ready,
    Compact,
    Grow { buckets: usize, bytes: usize },
    Overflow,
}

/// Mask zero denotes an unallocated table. Inputs describe a valid table.
pub fn plan(mask: usize, items: usize, growth_left: usize, additional: usize) -> Plan {
    if additional <= growth_left {
        return Plan::Ready;
    }
    let Some(required) = items.checked_add(additional) else {
        return Plan::Overflow;
    };
    let capacity = if mask < 8 { mask } else { (mask + 1) / 8 * 7 };
    if required <= capacity / 2 {
        return Plan::Compact;
    }
    let wanted = required.max(capacity + 1);
    let buckets = match wanted {
        0..=3 => 4,
        4..=7 => 8,
        8..=14 => 16,
        _ => {
            let Some(scaled) = wanted.checked_mul(8) else {
                return Plan::Overflow;
            };
            (scaled / 7).next_power_of_two()
        }
    };
    let Some(bytes) = buckets.checked_mul(65).and_then(|s| s.checked_add(16)) else {
        return Plan::Overflow;
    };
    if bytes > isize::MAX as usize - 15 {
        return Plan::Overflow;
    }
    Plan::Grow { buckets, bytes }
}

/// A caller-supplied allocation image. Rows are indexed in reverse memory
/// order, with control the opaque address immediately above the last byte.
pub struct Image<'a> {
    pub control: usize,
    pub rows: &'a mut [[u8; 64]],
    pub guard: Guard<'a>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure<E> {
    Overflow,
    Allocation { bytes: usize, alignment: usize },
    Hash(E),
}

impl<'a> Image<'a> {
    /// The allocator supplies initialized storage for simulation. Swap table
    /// ownership only after all hashes succeed. No process pointers are freed.
    pub fn reserve<E>(
        &mut self,
        additional: usize,
        mut hash: impl FnMut(&[u8; 64]) -> Result<u64, E>,
        allocate: impl FnOnce(usize, usize) -> Option<Image<'a>>,
        mut release: impl FnMut(SizedRelease),
    ) -> Result<(), Failure<E>> {
        let mask = self.rows.len().saturating_sub(1);
        let (buckets, bytes) =
            match plan(mask, self.guard.items, self.guard.growth_left, additional) {
                Plan::Ready => return Ok(()),
                Plan::Compact => {
                    return self
                        .guard
                        .compact(self.rows, hash, Some(&mut release))
                        .map_err(Failure::Hash);
                }
                Plan::Overflow => return Err(Failure::Overflow),
                Plan::Grow { buckets, bytes } => (buckets, bytes),
            };
        let mut next = allocate(buckets, bytes).ok_or(Failure::Allocation {
            bytes,
            alignment: 16,
        })?;
        assert_eq!(next.rows.len(), buckets);
        assert_eq!(next.guard.controls.len(), buckets + 16);
        next.guard.controls.fill(255);
        let mut live = self.guard.controls[..self.rows.len()]
            .iter()
            .enumerate()
            .filter(|&(_, tag)| *tag < 128)
            .map(|(i, _)| i);
        for _ in 0..self.guard.items {
            let row = &self.rows[live.next().expect("missing occupied row")];
            let h = match hash(row) {
                Ok(h) => h,
                Err(err) => {
                    release(slot_release(next.control, buckets - 1).unwrap());
                    return Err(Failure::Hash(err));
                }
            };
            let pos = available(next.guard.controls, buckets - 1, h as usize & (buckets - 1));
            write_tag(next.guard.controls, buckets - 1, pos, (h >> 57) as u8);
            next.rows[pos] = *row;
        }
        next.guard.items = self.guard.items;
        next.guard.recount(buckets - 1);
        let old = core::mem::replace(self, next);
        if let Some(request) = slot_release(old.control, mask) {
            release(request)
        }
        Ok(())
    }
}

/// Outer table word at +32 and the first word of initialized shared storage.
/// The remaining shared words are unused for a 20-byte key.
#[derive(Clone, Copy)]
pub struct AddressSeeds {
    pub table: u64,
    pub shared: u64,
}

fn fold(x: u64, y: u64) -> u64 {
    let product = u128::from(x) * u128::from(y);
    (product ^ (product >> 64)) as u64
}

impl AddressSeeds {
    /// Fresh writer at 0x5be195a followed by finish, also inline at 0x5be1e7e.
    pub fn hash(self, address: &[u8; 20]) -> u64 {
        let a = u64::from_le_bytes(address[..8].try_into().unwrap());
        let b = u64::from_le_bytes(address[8..16].try_into().unwrap());
        let tail = u32::from_le_bytes(address[16..].try_into().unwrap());
        let state = fold(a ^ self.table, b ^ self.shared);
        fold(state ^ u64::from(tail), self.shared)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Entry {
    Present { index: usize },
    Reserved { hash: u64, address: [u8; 20] },
}

impl<'a> Image<'a> {
    /// #115 0x5be1e70. Valid table with mirrored controls and at least one
    /// empty bucket, or zero rows for the unallocated sentinel.
    pub fn find_address(&self, address: &[u8; 20], hash: u64) -> Option<usize> {
        let mask = self.rows.len().checked_sub(1)?;
        let mut start = hash as usize & mask;
        let mut stride = 0;
        loop {
            let group = &self.guard.controls[start..start + 16];
            for (lane, &tag) in group.iter().enumerate() {
                if tag == (hash >> 57) as u8 {
                    let index = (start + lane) & mask;
                    if self.rows[index][..20] == *address {
                        return Some(index);
                    }
                }
            }
            if group.contains(&255) {
                return None;
            }
            stride += 16;
            start = (start + stride) & mask;
        }
    }

    /// A hit bypasses reserve even with no growth left. A miss keeps the
    /// requested hash across migration. Expose allocation failure to the model
    /// in place of entering the infallible caller's failure handler.
    pub fn address_entry(
        &mut self,
        seeds: AddressSeeds,
        address: [u8; 20],
        allocate: impl FnOnce(usize, usize) -> Option<Image<'a>>,
        release: impl FnMut(SizedRelease),
    ) -> Result<Entry, Failure<core::convert::Infallible>> {
        let hash = seeds.hash(&address);
        if let Some(index) = self.find_address(&address, hash) {
            return Ok(Entry::Present { index });
        }
        self.reserve(
            1,
            |row| Ok(seeds.hash(row[..20].try_into().unwrap())),
            allocate,
            release,
        )?;
        Ok(Entry::Reserved { hash, address })
    }
}
