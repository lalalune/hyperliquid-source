//! Spot gate over borrowed Linux #115 entry arrays. The caller supplies the
//! exclusion set and either precomputed hashes or per-map seed pairs.
use super::{Decision, band, status};

/// Index words in increasing memory order immediately before control byte 0.
/// Controls include the trailing bytes needed for an unaligned 16-byte group.
pub struct Probe<'a, H = u64> {
    pub hash: H,
    pub indices: &'a [u64],
    pub controls: &'a [u8],
}

pub struct Entries<'a, const WIDTH: usize, H = u64> {
    pub rows: &'a [[u8; WIDTH]],
    /// Ignored on the native zero and single entry fast paths.
    pub probe: Option<Probe<'a, H>>,
}

pub struct Metadata<'a, H = u64> {
    pub tokens: &'a [[u8; 32]],
    pub excluded: Exclusions<'a>,
    pub routes: Entries<'a, 24, H>,
    pub available: Entries<'a, 160, H>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    TokenIndex,
    InvalidTree,
    EntryIndex(u64),
    /// Missing or malformed snapshot, including an exhausted probe cycle.
    InvalidTable,
}

fn word(row: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(row[offset..offset + 8].try_into().unwrap())
}

impl<const WIDTH: usize, H> Entries<'_, WIDTH, H> {
    fn find(
        &self,
        key: u64,
        offset: usize,
        hash_key: fn(&H, u64) -> u64,
    ) -> Result<Option<&[u8; WIDTH]>, Error> {
        match self.rows {
            [] => return Ok(None),
            [row] => return Ok((word(row, offset) == key).then_some(row)),
            _ => {}
        }
        let table = self.probe.as_ref().ok_or(Error::InvalidTable)?;
        let count = table.indices.len();
        if !count.is_power_of_two() {
            return Err(Error::InvalidTable);
        }
        let mask = count - 1;
        let hash = hash_key(&table.hash, key);
        let tag = (hash >> 57) as u8;
        let mut start = hash as usize & mask;
        // Triangular increments visit each group once for power-of-two tables.
        for step in 1..=count.div_ceil(16) {
            let group = table
                .controls
                .get(start..start + 16)
                .ok_or(Error::InvalidTable)?;
            for (lane, &control) in group.iter().enumerate() {
                if control == tag {
                    let bucket = (start + lane) & mask;
                    let index = table.indices[mask - bucket];
                    let row = self
                        .rows
                        .get(index as usize)
                        .ok_or(Error::EntryIndex(index))?;
                    if word(row, offset) == key {
                        return Ok(Some(row));
                    }
                }
            }
            if group.contains(&0xff) {
                return Ok(None);
            }
            start = (start + step * 16) & mask;
        }
        Err(Error::InvalidTable)
    }
}

/// Hash inputs correspond to the token key and the resolved route value,
/// respectively. Rows and controls must describe the same stable snapshot.
pub fn spot(meta: &Metadata<'_>, index: usize, a: u64, b: u64, p: f64) -> Result<Decision, Error> {
    evaluate(meta, index, a, b, p, |hash, _| *hash)
}

/// Both probes carry the two little-endian state words at core+0x38 and +0x40.
/// The second hash uses the resolved route value, even if it differs from the token.
#[cfg(feature = "seeded")]
pub fn spot_seeded(
    meta: &Metadata<'_, [u64; 2]>,
    index: usize,
    a: u64,
    b: u64,
    p: f64,
) -> Result<Decision, Error> {
    evaluate(meta, index, a, b, p, |&[first, second], key| {
        node115_u64_key_hash::fresh_hash(first, second, key)
    })
}

fn evaluate<H>(
    meta: &Metadata<'_, H>,
    index: usize,
    a: u64,
    b: u64,
    p: f64,
    hash_key: fn(&H, u64) -> u64,
) -> Result<Decision, Error> {
    let key = word(meta.tokens.get(index).ok_or(Error::TokenIndex)?, 0);
    if meta.excluded.contains(key)? {
        return Ok(status(0x195));
    }
    let Some(route) = meta.routes.find(key, 8, hash_key)? else {
        return Ok(band(a, b, p));
    };
    if meta
        .available
        .find(word(route, 16), 152, hash_key)?
        .is_none()
    {
        return Ok(status(0x195));
    }
    Ok(status(if a <= 99_999_000 { 0x1a2 } else { 0x100 }))
}

/// Either decoded keys or a snapshot of the tree at state+0x210.
/// Node addresses are opaque identifiers, never dereferenced as pointers.
pub enum Exclusions<'a> {
    Flat(&'a [u64]),
    Tree {
        root: u64,
        height: u64,
        nodes: &'a [(u64, &'a [u8])],
    },
}

impl Exclusions<'_> {
    /// Read only the path selected by unsigned comparisons. The snapshot
    /// must have unique addresses and sorted keys, like the native set.
    pub fn contains(&self, key: u64) -> Result<bool, Error> {
        let (mut address, mut depth, nodes) = match *self {
            Self::Flat(keys) => return Ok(keys.contains(&key)),
            Self::Tree { root: 0, .. } => return Ok(false),
            Self::Tree {
                root,
                height,
                nodes,
            } => (root, height, nodes),
        };
        if depth >= nodes.len() as u64 {
            return Err(Error::InvalidTree);
        }
        loop {
            let (_, node) = nodes
                .iter()
                .find(|(id, _)| *id == address)
                .ok_or(Error::InvalidTree)?;
            let count = u16::from_le_bytes(
                node.get(0x62..0x64)
                    .ok_or(Error::InvalidTree)?
                    .try_into()
                    .unwrap(),
            ) as usize;
            // Eleven complete u64 keys fit before the length field.
            if count > 11 {
                return Err(Error::InvalidTree);
            }
            let mut edge = 0;
            while edge < count {
                match key.cmp(&word(node, 8 + edge * 8)) {
                    core::cmp::Ordering::Equal => return Ok(true),
                    core::cmp::Ordering::Less => break,
                    core::cmp::Ordering::Greater => edge += 1,
                }
            }
            if depth == 0 {
                return Ok(false);
            }
            let offset = 0x68 + edge * 8;
            address = word(node.get(offset..offset + 8).ok_or(Error::InvalidTree)?, 0);
            if address == 0 {
                return Err(Error::InvalidTree);
            }
            depth -= 1;
        }
    }
}
