//! #115 key resolution. The sorted override map at +0xa18 and the indexed
//! alias table at +0x3ca0 have different lookup and chaining rules.

use action_wire::Address;
use std::collections::{BTreeMap, VecDeque};

/// Key and target fields of a small-map record, omitting the unrelated bytes.
/// The ring is sorted in logical order, including across its wrap point.
pub enum Overrides<'a> {
    Ring(&'a VecDeque<(Address, Address)>),
    Tree(&'a BTreeMap<Address, Address>),
}

impl Overrides<'_> {
    fn get(&self, user: &Address) -> Option<Address> {
        match self {
            Self::Ring(rows) => rows
                .binary_search_by_key(user, |row| row.0)
                .ok()
                .map(|i| rows[i].1),
            Self::Tree(rows) => rows.get(user).copied(),
        }
    }

    /// 0x2a8ab70 performs *at most two* lookups. Even a cycle terminates.
    pub fn resolve(&self, user: &Address) -> Option<Address> {
        let first = self.get(user)?;
        Some(self.get(&first).unwrap_or(first))
    }
}

/// State order and keys at 0x471747b..0x47174a9. The key words are retained
/// separately from the four live lanes.
#[repr(C)]
struct Sip13 {
    v0: u64,
    v2: u64,
    v1: u64,
    v3: u64,
    k0: u64,
    k1: u64,
    length: u64,
    tail: u64,
    pending: usize,
}

impl Sip13 {
    fn round(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13) ^ self.v0;
        self.v0 = self.v0.rotate_left(32);
        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16) ^ self.v2;
        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21) ^ self.v0;
        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17) ^ self.v2;
        self.v2 = self.v2.rotate_left(32);
    }

    fn block(&mut self, value: u64) {
        self.v3 ^= value;
        self.round();
        self.v0 ^= value;
    }

    // Only the fresh-state path of 0x45927a0 is needed for the address.
    #[inline(never)]
    fn write_address(&mut self, user: &[u8]) {
        self.length = self.length.wrapping_add(user.len() as u64);
        let mut blocks = user.chunks_exact(8);
        for bytes in &mut blocks {
            self.block(u64::from_le_bytes(bytes.try_into().unwrap()));
        }
        let mut tail = [0; 8];
        self.pending = blocks.remainder().len();
        tail[..self.pending].copy_from_slice(blocks.remainder());
        self.tail = u64::from_le_bytes(tail);
    }
}

/// 0x4717440 hashes exactly 20 bytes without a slice length prefix.
pub fn hash_address(k0: u64, k1: u64, user: &Address) -> u64 {
    let mut h = Sip13 {
        v0: k0 ^ 0x736f6d6570736575,
        v2: k0 ^ 0x6c7967656e657261,
        v1: k1 ^ 0x646f72616e646f6d,
        v3: k1 ^ 0x7465646279746573,
        k0,
        k1,
        length: 0,
        tail: 0,
        pending: 0,
    };
    h.write_address(user);
    h.block(h.tail | h.length << 56);
    h.v2 ^= 0xff;
    for _ in 0..3 {
        h.round();
    }
    h.v0 ^ h.v1 ^ h.v2 ^ h.v3
}

/// The probe consumes rows with key at +8, target at +0x1c and stride 48.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AliasRow {
    pub hash: u64,
    pub key: Address,
    pub target: Address,
}

/// Buckets are in logical order (bucket i is stored at ctrl - 8*(i+1)).
/// Include the 15 readable trailing control bytes for an unaligned group.
pub struct AliasTable<'a> {
    pub rows: &'a [AliasRow],
    pub controls: &'a [u8],
    pub buckets: &'a [usize],
    pub seeds: [u64; 2],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AliasError {
    InvalidLayout,
    IndexOutOfBounds(usize),
    NoTerminator,
}

impl AliasTable<'_> {
    /// 0x3ed25b0. Compare all candidates in a group before testing for
    /// empty (0xff). Deleted (0x80) does not end the probe.
    fn probe(&self, hash: u64, user: &Address) -> Result<Option<Address>, AliasError> {
        let count = self.buckets.len();
        if !count.is_power_of_two() || self.controls.len() < count + 15 {
            return Err(AliasError::InvalidLayout);
        }
        let mask = count - 1;
        let mut pos = hash as usize & mask;
        for group in 0..count.div_ceil(16) {
            let controls = &self.controls[pos..pos + 16];
            for (lane, &byte) in controls.iter().enumerate() {
                if byte == (hash >> 57) as u8 {
                    let i = self.buckets[(pos + lane) & mask];
                    let row = self.rows.get(i).ok_or(AliasError::IndexOutOfBounds(i))?;
                    if row.key == *user {
                        return Ok(Some(row.target));
                    }
                }
            }
            if controls.contains(&0xff) {
                return Ok(None);
            }
            pos = (pos + 16 * (group + 1)) & mask;
        }
        // Corrupt table. Bound the scan instead of following a cyclic probe.
        Err(AliasError::NoTerminator)
    }

    pub fn resolve(&self, overrides: &Overrides<'_>, user: Address) -> Result<Address, AliasError> {
        if let Some(key) = overrides.resolve(&user) {
            return Ok(key);
        }
        Ok(self.registered_owner(&user)?.unwrap_or(user))
    }

    /// The sub-account check at 0x2c00d20 uses only the indexed table.
    /// A missing row and a row pointing to the same account are distinct.
    pub(crate) fn registered_owner(&self, user: &Address) -> Result<Option<Address>, AliasError> {
        match self.rows {
            [] => Ok(None),
            [row] => Ok((row.key == *user).then_some(row.target)),
            _ => self.probe(hash_address(self.seeds[0], self.seeds[1], user), user),
        }
    }
}
