//! The address maps at +0x60 and +0x370 used by #115 0x44a9430.
use super::{
    convert_cell, finish_third, held_amount, ConversionAccumulators, ConversionCell,
    ConversionStop, HeldStore, VaultAmountResult,
};
use crate::{weight_update::amount::ThirdAmounts, Address};

/// Logical view. Bucket i pairs control[i] with the index stored i+1
/// words before the control array. Omit the mirrored control suffix.
/// For fewer than two rows the native fast paths ignore the buckets.
pub struct AddressIndex<'a, T> {
    pub seeds: [u64; 2],
    pub rows: &'a [(Address, T)],
    pub buckets: &'a [(u8, usize)],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexStop {
    /// Native bounds panic while dereferencing a matching fingerprint.
    Bounds {
        index: usize,
        len: usize,
    },
    /// Reconstruction guard for a malformed table or exhausted probe.
    InvalidTable,
    Conversion(ConversionStop),
}

// SipHash-1-3 over the raw address (no slice length prefix), 0x4717440.
fn address_hash([a, b]: [u64; 2], key: &Address) -> u64 {
    fn mix([a, b, c, d]: &mut [u64; 4]) {
        *a = a.wrapping_add(*b);
        *c = c.wrapping_add(*d);
        *b = b.rotate_left(13) ^ *a;
        *d = d.rotate_left(16) ^ *c;
        *a = a.rotate_left(32).wrapping_add(*d);
        *c = c.wrapping_add(*b);
        *d = d.rotate_left(21) ^ *a;
        *b = b.rotate_left(17) ^ *c;
        *c = c.rotate_left(32);
    }
    let mut v = [
        a ^ 0x736f6d6570736575,
        b ^ 0x646f72616e646f6d,
        a ^ 0x6c7967656e657261,
        b ^ 0x7465646279746573,
    ];
    for word in [
        u64::from_le_bytes(key[..8].try_into().unwrap()),
        u64::from_le_bytes(key[8..16].try_into().unwrap()),
        u64::from(u32::from_le_bytes(key[16..].try_into().unwrap())) | (20u64 << 56),
    ] {
        v[3] ^= word;
        mix(&mut v);
        v[0] ^= word;
    }
    v[2] ^= 255;
    for _ in 0..3 {
        mix(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

impl<T: Copy> AddressIndex<'_, T> {
    /// Shared behavior of 0x4716be0 and 0x4716cc0. An empty byte ends
    /// probing only after all fingerprint candidates in its group.
    pub fn lookup(&self, key: &Address) -> Result<Option<T>, IndexStop> {
        match self.rows {
            [] => return Ok(None),
            [(addr, value)] => return Ok((addr == key).then_some(*value)),
            _ => {}
        }
        let n = self.buckets.len();
        if !n.is_power_of_two() {
            return Err(IndexStop::InvalidTable);
        }
        let hash = address_hash(self.seeds, key);
        let tag = (hash >> 57) as u8;
        let mut pos = hash as usize & (n - 1);
        for group in 1..=n.div_ceil(16) {
            let mut empty = false;
            for lane in 0..16.min(n) {
                let (control, index) = self.buckets[(pos + lane) & (n - 1)];
                empty |= control == 255;
                if control == tag {
                    let (addr, value) = self.rows.get(index).ok_or(IndexStop::Bounds {
                        index,
                        len: self.rows.len(),
                    })?;
                    if addr == key {
                        return Ok(Some(*value));
                    }
                }
            }
            if empty || n < 16 {
                return Ok(None);
            }
            pos = (pos + 16 * group) & (n - 1);
        }
        Err(IndexStop::InvalidTable)
    }
}

/// Ready first and second defaults. The balance probe must happen only
/// after conversion returns, even if its index is corrupt.
pub fn indexed_amount(
    key: &Address,
    cells: AddressIndex<'_, ConversionCell<'_>>,
    default: ConversionCell<'_>,
    values: &[u64],
    balances: AddressIndex<'_, HeldStore<'_>>,
    default_held: HeldStore<'_>,
    third: &ThirdAmounts<'_>,
) -> Result<(VaultAmountResult, ConversionAccumulators), IndexStop> {
    let acc = convert_cell(cells.lookup(key)?, default, values).map_err(IndexStop::Conversion)?;
    let balance = held_amount(balances.lookup(key)?, default_held);
    Ok((finish_third(key, acc.signed_total, balance, third), acc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_at_the_two_probe_entries() {
        let key = std::array::from_fn(|i| i as u8);
        // indexed-amount/after.log, RSI observed at the two call targets.
        assert_eq!(
            address_hash([0x0123456789abcdef, 0x0fedcba987654321], &key),
            0xba2c671c4d6cf3d2
        );
        assert_eq!(
            address_hash([0x1111222233334444, 0x5555666677778888], &key),
            0xfcb94a724016fbe1
        );
    }

    #[test]
    fn candidates_after_empty_and_deleted_controls() {
        let key = std::array::from_fn(|i| i as u8);
        let mut decoy = key;
        decoy[19] ^= 1;
        let rows = [(decoy, 10), (key, 20)];
        let mut buckets = [(128, 0); 32];
        // The first group starts at slot 1. A tombstone does not end it.
        buckets[17] = (0x7e, 0);
        buckets[18] = (255, 0);
        buckets[19] = (0x7e, 1);
        let lookup = |buckets: &[(u8, usize)]| {
            AddressIndex {
                seeds: [0x1111222233334444, 0x5555666677778888],
                rows: &rows,
                buckets,
            }
            .lookup(&key)
        };
        assert_eq!(lookup(&buckets), Ok(Some(20)));
        buckets[19].1 = 2;
        assert_eq!(
            lookup(&buckets),
            Err(IndexStop::Bounds { index: 2, len: 2 })
        );
        buckets[1] = (255, 0);
        assert_eq!(lookup(&buckets), Ok(None));
    }
}
