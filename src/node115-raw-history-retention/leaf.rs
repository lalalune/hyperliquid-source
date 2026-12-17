//! Leaf storage projection of #115 0x4c5f1b0, through 0x4c5f4d7.
//! Parent propagation, allocation failure and native return ABI are excluded.
use crate::Digest;

pub const IMAGE_BYTES: usize = 456;
const KEYS: usize = 360;
const COUNT: usize = 450;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    image: [u8; IMAGE_BYTES],
}

/// Validation errors of this safe adapter, not recovered native error tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidLeaf {
    Count,
    Order,
    Position,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Left,
    Right,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Split {
    pub promoted: (u64, Digest),
    pub right: Leaf,
    pub inserted_side: Side,
    pub inserted_index: usize,
}

impl Leaf {
    /// Validate the initialized active entries. Inactive bytes and parent
    /// metadata are opaque; this does not validate an entire native tree.
    pub fn from_image(image: [u8; IMAGE_BYTES]) -> Result<Self, InvalidLeaf> {
        let leaf = Self { image };
        if leaf.len() > 11 {
            return Err(InvalidLeaf::Count);
        }
        for i in 1..leaf.len() {
            if leaf.entry(i - 1).unwrap().0 >= leaf.entry(i).unwrap().0 {
                return Err(InvalidLeaf::Order);
            }
        }
        Ok(leaf)
    }

    /// Zero padding is an adapter choice; native unused storage is unspecified.
    pub fn empty() -> Self {
        Self {
            image: [0; IMAGE_BYTES],
        }
    }
    pub fn image(&self) -> &[u8; IMAGE_BYTES] {
        &self.image
    }
    pub fn len(&self) -> usize {
        u16::from_le_bytes(self.image[COUNT..COUNT + 2].try_into().unwrap()) as usize
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn entry(&self, index: usize) -> Option<(u64, Digest)> {
        if index >= self.len() {
            return None;
        }
        Some((
            u64::from_le_bytes(
                self.image[KEYS + index * 8..KEYS + (index + 1) * 8]
                    .try_into()
                    .unwrap(),
            ),
            self.image[index * 32..(index + 1) * 32].try_into().unwrap(),
        ))
    }
    fn set_len(&mut self, len: usize) {
        self.image[COUNT..COUNT + 2].copy_from_slice(&(len as u16).to_le_bytes());
    }
    fn insert_nonfull(&mut self, index: usize, key: u64, digest: Digest) {
        let len = self.len();
        self.image
            .copy_within(KEYS + index * 8..KEYS + len * 8, KEYS + (index + 1) * 8);
        self.image[KEYS + index * 8..KEYS + (index + 1) * 8].copy_from_slice(&key.to_le_bytes());
        self.image
            .copy_within(index * 32..len * 32, (index + 1) * 32);
        self.image[index * 32..(index + 1) * 32].copy_from_slice(&digest);
        self.set_len(len + 1);
    }

    /// Insert at a previously resolved vacant edge. The adapter checks order
    /// before any write. Native callers establish vacancy upstream instead.
    /// A split preserves the old pivot, redistributes, then inserts; it does
    /// not promote the median of the final twelve-entry sequence uniformly.
    pub fn insert_at(
        &mut self,
        index: usize,
        key: u64,
        digest: Digest,
    ) -> Result<Option<Split>, InvalidLeaf> {
        let len = self.len();
        if index > len {
            return Err(InvalidLeaf::Position);
        }
        if (index > 0 && self.entry(index - 1).unwrap().0 >= key)
            || (index < len && key >= self.entry(index).unwrap().0)
        {
            return Err(InvalidLeaf::Order);
        }
        if len < 11 {
            self.insert_nonfull(index, key, digest);
            return Ok(None);
        }
        let (pivot, side, local) = match index {
            0..=4 => (4, Side::Left, index),
            5 => (5, Side::Left, 5),
            6 => (5, Side::Right, 0),
            _ => (6, Side::Right, index - 7),
        };
        let promoted = self.entry(pivot).unwrap();
        let count = len - pivot - 1;
        let mut right = Self::empty();
        right.image[KEYS..KEYS + count * 8]
            .copy_from_slice(&self.image[KEYS + (pivot + 1) * 8..KEYS + len * 8]);
        right.image[..count * 32].copy_from_slice(&self.image[(pivot + 1) * 32..len * 32]);
        right.set_len(count);
        self.set_len(pivot);
        match side {
            Side::Left => self.insert_nonfull(local, key, digest),
            Side::Right => right.insert_nonfull(local, key, digest),
        }
        Ok(Some(Split {
            promoted,
            right,
            inserted_side: side,
            inserted_index: local,
        }))
    }
}
