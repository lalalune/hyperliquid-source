//! Entry positions in sorted #115 referral indexes. Inputs must be sorted
//! and unique in logical order. Only probed keys are inspected.
use crate::{
    volume::{
        word, Allocations,
        SnapshotError::{self, *},
    },
    Address,
};
use core::cmp::Ordering;

#[derive(Debug, Eq, PartialEq)]
pub enum Entry {
    Occupied(usize),
    Vacant(usize),
}

/// Search the address index at registration state +0xf8.
pub fn referrer(
    header: &[u8],
    memory: &Allocations<'_>,
    user: &Address,
) -> Result<Entry, SnapshotError> {
    search(header, memory, 104, |row| Ok(row[..20].cmp(user)))
}

fn search(
    header: &[u8],
    memory: &Allocations<'_>,
    stride: usize,
    compare: impl Fn(&[u8]) -> Result<Ordering, SnapshotError>,
) -> Result<Entry, SnapshotError> {
    let capacity = word(header, 0)?;
    if capacity == 1 << 63 {
        return Err(InvalidLayout);
    }
    let count = word(header, 24)?;
    if count == 0 {
        return Ok(Entry::Vacant(0));
    }
    let head = word(header, 16)?;
    if head >= capacity || count > capacity {
        return Err(InvalidLayout);
    }
    let bytes = memory.get(&word(header, 8)?).ok_or(MissingAllocation)?;
    let size = (capacity as usize)
        .checked_mul(stride)
        .ok_or(InvalidLayout)?;
    let slots = bytes.get(..size).ok_or(Truncated)?;
    let (mut low, mut high) = (0, count as usize);
    while low < high {
        let mid = low + (high - low) / 2;
        let start = (head as usize + mid) % capacity as usize * stride;
        match compare(&slots[start..start + stride])? {
            Ordering::Equal => return Ok(Entry::Occupied(mid)),
            Ordering::Less => low = mid + 1,
            Ordering::Greater => high = mid,
        }
    }
    Ok(Entry::Vacant(low))
}

/// Search sorted String keys at registration state +0x118.
pub fn code(
    header: &[u8],
    memory: &Allocations<'_>,
    requested: &str,
) -> Result<Entry, SnapshotError> {
    search(header, memory, 48, |slot| {
        compare_code(slot, memory, requested)
    })
}

fn compare_code(
    slot: &[u8],
    memory: &Allocations<'_>,
    requested: &str,
) -> Result<Ordering, SnapshotError> {
    let len = word(slot, 16)?;
    if len > word(slot, 0)? {
        return Err(InvalidLayout);
    }
    let key = if len == 0 {
        &[][..]
    } else {
        memory
            .get(&word(slot, 8)?)
            .ok_or(MissingAllocation)?
            .get(..len as usize)
            .ok_or(Truncated)?
    };
    Ok(key.cmp(requested.as_bytes()))
}

/// Representation after entry lookup, before inserting a vacant key.
#[derive(Debug, PartialEq, Eq)]
pub enum Representation {
    Tree,
    Deque,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Lookup {
    pub occupied: bool,
    pub representation: Representation,
}

struct TreeLayout {
    keys: usize,
    stride: usize,
    len: usize,
    edges: usize,
}

/// Predict membership and conversion without moving entries. Assumes a
/// consistent, sorted snapshot. Inspect only the original search path,
/// including when the native helper would first flatten a small tree.
fn lookup(
    header: &[u8],
    memory: &Allocations<'_>,
    layout: TreeLayout,
    deque: impl FnOnce() -> Result<Entry, SnapshotError>,
    compare: impl Fn(&[u8]) -> Result<Ordering, SnapshotError>,
) -> Result<Lookup, SnapshotError> {
    use Representation::*;
    let count = word(header, 24)?;
    if word(header, 0)? != 1 << 63 {
        let occupied = matches!(deque()?, Entry::Occupied(_));
        return Ok(Lookup {
            occupied,
            representation: if !occupied && count >= 64 {
                Tree
            } else {
                Deque
            },
        });
    }
    Ok(Lookup {
        occupied: tree_position(header, memory, layout, compare)?.is_some(),
        representation: if count < 32 { Deque } else { Tree },
    })
}

// Preserve the hit location for occupied modification, including internal keys.
fn tree_position(
    header: &[u8],
    memory: &Allocations<'_>,
    layout: TreeLayout,
    compare: impl Fn(&[u8]) -> Result<Ordering, SnapshotError>,
) -> Result<Option<(u64, usize)>, SnapshotError> {
    let count = word(header, 24)?;
    if count == 0 {
        return Ok(None);
    }
    let mut address = word(header, 8)?;
    let mut height = word(header, 16)?;
    if height >= 64 {
        return Err(InvalidLayout);
    }
    loop {
        if address == 0 {
            return Err(InvalidLayout);
        }
        let node = memory.get(&address).ok_or(MissingAllocation)?;
        let bytes = node.get(layout.len..layout.len + 2).ok_or(Truncated)?;
        let n = u16::from_le_bytes(bytes.try_into().unwrap()) as usize;
        if !(1..=11).contains(&n) || n as u64 > count {
            return Err(InvalidLayout);
        }
        let mut edge = 0;
        while edge < n {
            let start = layout.keys + edge * layout.stride;
            match compare(node.get(start..start + layout.stride).ok_or(Truncated)?)? {
                Ordering::Equal => return Ok(Some((address, edge))),
                Ordering::Greater => break,
                Ordering::Less => edge += 1,
            }
        }
        if height == 0 {
            return Ok(None);
        }
        address = word(node, layout.edges + edge * 8)?;
        height -= 1;
    }
}

const ADDRESS_TREE: TreeLayout = TreeLayout {
    keys: 0x378,
    stride: 20,
    len: 0x456,
    edges: 0x458,
};

const CODE_TREE: TreeLayout = TreeLayout {
    keys: 8,
    stride: 24,
    len: 0x1ee,
    edges: 0x1f0,
};

/// Registration entry helper at 0x3ccb770, state +0xf8.
pub fn lookup_referrer(
    header: &[u8],
    memory: &Allocations<'_>,
    user: &Address,
) -> Result<Lookup, SnapshotError> {
    lookup(
        header,
        memory,
        ADDRESS_TREE,
        || referrer(header, memory, user),
        |key| Ok(key.cmp(user)),
    )
}

/// Registration entry helper at 0x3cc9c90, state +0x118.
pub fn lookup_code(
    header: &[u8],
    memory: &Allocations<'_>,
    requested: &str,
) -> Result<Lookup, SnapshotError> {
    lookup(
        header,
        memory,
        CODE_TREE,
        || code(header, memory, requested),
        |slot| compare_code(slot, memory, requested),
    )
}

/// Predict the normal RegisterReferrer reply without writing either index.
/// Supply a user reward value from the same snapshot (None for no user).
/// Both indexes may be deques or trees. Representation changes
/// preserve membership and are not materialized here.
pub fn registration_reply(
    state: &[u8],
    user: &Address,
    requested: &str,
    reward: Option<&[u8]>,
    memory: &Allocations<'_>,
) -> Result<crate::RegistrationReply, SnapshotError> {
    use crate::Status;
    crate::registration(requested, || {
        let total = reward
            .map(|r| crate::volume::total(r, memory))
            .transpose()?
            .unwrap_or(0);
        if total < 1_000_000 {
            return Ok(Status::InsufficientVolume);
        }
        if lookup_referrer(state.get(0xf8..).ok_or(Truncated)?, memory, user)?.occupied {
            return Ok(Status::AlreadyRegistered);
        }
        Ok(
            if lookup_code(state.get(0x118..).ok_or(Truncated)?, memory, requested)?.occupied {
                Status::CodeTaken
            } else {
                Status::Accepted
            },
        )
    })
}

pub mod vacant;

pub mod insert;
