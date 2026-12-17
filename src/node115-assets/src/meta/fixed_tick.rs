//! Read-only projection of the spot override index at metadata +0x48.
use super::{MetaError, Token, token_hash::fresh_hash};

/// Entries retain their native three words (only word one is compared).
/// Bucket i is the word i+1 positions *before* the control pointer.
/// Controls include the native trailing group so an unaligned read can
/// cross the end, including padding for tables smaller than 16 buckets.
#[derive(Clone, Copy, Debug)]
pub struct FixedTickIndex<'a> {
    pub entries: &'a [[u64; 3]],
    pub buckets: &'a [usize],
    pub controls: &'a [u8],
    pub seeds: [u64; 2],
}

impl FixedTickIndex<'_> {
    /// #115 0x3d1a21d..0x3d1a28b. Neither short path reads the hash table.
    pub fn contains(&self, token: Token) -> Result<bool, MetaError> {
        match self.entries {
            [] => Ok(false),
            [one] => Ok(one[1] == token.0),
            _ => {
                let hash = fresh_hash(self.seeds[0], self.seeds[1], token.0);
                self.validate_hit(self.find(hash, token)?)
            }
        }
    }

    fn validate_hit(&self, hit: Option<usize>) -> Result<bool, MetaError> {
        if let Some(index) = hit {
            self.entry(index)?;
        }
        Ok(hit.is_some())
    }

    fn entry(&self, index: usize) -> Result<&[u64; 3], MetaError> {
        self.entries
            .get(index)
            .ok_or(MetaError::TickEntryOutOfBounds {
                index,
                len: self.entries.len(),
            })
    }

    // 0x3ed2180. Project the vector comparison in increasing set-bit order.
    fn find(&self, hash: u64, token: Token) -> Result<Option<usize>, MetaError> {
        let count = self.buckets.len();
        if !count.is_power_of_two() {
            return Err(MetaError::InvalidTickTable);
        }
        let mask = count - 1;
        let tag = (hash >> 57) as u8;
        let mut start = hash as usize & mask;
        // Triangular strides visit every group once for power-of-two
        // capacities. Stop a malformed all-full table after that cycle.
        for step in 1..=count.div_ceil(16) {
            let group = self
                .controls
                .get(start..start + 16)
                .ok_or(MetaError::InvalidTickTable)?;
            for (lane, &ctrl) in group.iter().enumerate() {
                if ctrl == tag {
                    let index = self.buckets[(start + lane) & mask];
                    if self.entry(index)?[1] == token.0 {
                        return Ok(Some(index));
                    }
                }
            }
            if group.contains(&0xff) {
                return Ok(None);
            }
            start = (start + step * 16) & mask;
        }
        Err(MetaError::InvalidTickTable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_corrupted_callee_result() {
        let table = FixedTickIndex {
            entries: &[[0; 3]; 2],
            buckets: &[],
            controls: &[],
            seeds: [0; 2],
        };
        assert_eq!(
            table.validate_hit(Some(2)),
            Err(MetaError::TickEntryOutOfBounds { index: 2, len: 2 })
        );
    }
}
