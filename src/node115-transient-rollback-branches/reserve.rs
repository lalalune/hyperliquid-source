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
