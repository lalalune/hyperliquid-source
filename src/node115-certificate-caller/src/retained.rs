//! Retained-row validator at 0x4fadcc0. Initialized synthetic snapshots only.
//! Neither the owner nor descriptor pointer fields are dereferenced.

const ABSENT: u64 = (1 << 63) + 1;

fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

/// The owner prefix includes the child's nested hash. The descriptor ends
/// with the final-row flag. Unused regions can contain arbitrary padding.
pub struct RetainedRow<'a> {
    pub owner: &'a [u8; 0x368],
    pub descriptor: &'a [u8; 50],
}

impl RetainedRow<'_> {
    fn has_proof(&self) -> bool {
        word(self.owner, 0x188) != 1 << 63
    }

    fn is_final(&self) -> bool {
        self.descriptor[49] & 1 != 0
    }

    /// True continues to attachment validation without writing the result.
    /// On rejection only the native result fields are overwritten.
    pub fn admit_header(&self, out: &mut [u8; 72], signed: impl FnOnce(&[u8]) -> [u8; 72]) -> bool {
        if !self.is_final() && self.has_proof() {
            out[0] = 26;
            return false;
        }
        let base = if word(self.owner, 0x28) == ABSENT {
            0x30
        } else if word(self.owner, 0xb8) == ABSENT {
            0x28
        } else {
            0xb8
        };
        let observed = word(self.owner, base + 0x30);
        let expected = word(self.descriptor, 0);
        if observed != expected {
            out[0] = 22;
            out[8..16].copy_from_slice(&observed.to_le_bytes());
            out[16..24].copy_from_slice(&expected.to_le_bytes());
            return false;
        }
        if self.descriptor[16] & 1 != 0 {
            let hash = &self.owner[base + 0x48..base + 0x68];
            let previous = &self.descriptor[17..49];
            if hash != previous {
                out[0] = 23;
                out[1..33].copy_from_slice(hash);
                out[33..65].copy_from_slice(previous);
                return false;
            }
        }
        let record = signed(&self.owner[0x10..0x188]);
        if record[0] != 46 {
            *out = record;
            return false;
        }
        true
    }
}
