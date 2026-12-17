//! Native range result writes at 0x3cd80d0. Addresses are synthetic.
//! Unwritten words retain the caller's contents and must not be interpreted.
use super::{check_bounds, Bound, Tree};

/// The backing storage must correspond to the supplied four-word map header.
/// The wrapper does not inspect the tree's fourth (length) word.
pub struct Storage<'a> {
    pub tree: &'a Tree,
    pub slots: &'a [[u8; 40]],
}

impl Storage<'_> {
    /// Model the seven output qwords. Invalid queries short-circuit even the
    /// representation test. Errors describe offline storage premises only.
    pub fn write_range(
        &self,
        header: [u64; 4],
        start: Bound,
        end: Bound,
        out: &mut [u64; 7],
    ) -> Result<(), &'static str> {
        if check_bounds(start, end).is_err() {
            out[0] = 0;
            return Ok(());
        }
        let [capacity, base, head, len] = header;
        if capacity == 1 << 63 {
            if base != self.tree.root || (base != 0 && head != self.tree.height as u64) {
                return Err("tree header mismatch");
            }
            if let Some(edges) = self.tree.outer_range_edges(start, end) {
                *out = [
                    2,
                    edges.start.node,
                    0,
                    edges.start.index as u64,
                    edges.end.node,
                    0,
                    edges.end.index as u64,
                ];
            } else {
                out[1] = 0;
                out[4] = 0;
                out[0] = 2;
            }
            return Ok(());
        }
        if capacity != self.slots.len() as u64 || len > capacity || head >= capacity.max(1) {
            return Err("invalid ring dimensions");
        }
        if base == 0 || base.checked_add(40 * capacity).is_none() {
            return Err("invalid ring address");
        }
        // Logical order may cross the allocation boundary once.
        let key = |i: u64| {
            let slot = &self.slots[((head + i) % capacity) as usize];
            u64::from_le_bytes(slot[..8].try_into().unwrap())
        };
        if (1..len).any(|i| key(i - 1) > key(i)) {
            return Err("unordered live keys");
        }
        let rank = |bound, lower| {
            let (needle, through) = match bound {
                Bound::Unbounded => return if lower { 0 } else { len },
                Bound::Included(k) => (k, !lower),
                Bound::Excluded(k) => (k, lower),
            };
            let (mut left, mut right) = (0, len);
            while left < right {
                let mid = left + (right - left) / 2;
                let k = key(mid);
                if k < needle || (through && k == needle) {
                    left = mid + 1;
                } else {
                    right = mid;
                }
            }
            left
        };
        let lo = rank(start, true);
        let hi = rank(end, false);
        // At equality #115 canonicalizes even a nonzero logical gap to base.
        let first = if lo == hi { 0 } else { (head + lo) % capacity };
        let n = (hi - lo).min(capacity - first);
        let address = |i| base + 40 * i;
        out[..5].copy_from_slice(&[
            1,
            address(first),
            address(first + n),
            base,
            address(hi - lo - n),
        ]);
        Ok(())
    }
}
