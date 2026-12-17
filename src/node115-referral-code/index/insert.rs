//! Normal registration on owned snapshot allocations including full allocated deques.
use super::{
    code, referrer, registration_reply,
    vacant::{rows, Copies},
    Entry,
};
use crate::{
    volume::{
        word, Allocations,
        SnapshotError::{self, *},
    },
    Address, RegistrationReply,
};
use alloc::{collections::BTreeMap, vec::Vec};

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Reply(RegistrationReply),
    /// Accepted by the gates, but at least one index needs a different write path.
    NeedsGrowthOrTree,
}

struct Slot<const N: usize> {
    base: u64,
    capacity: usize,
    head: usize,
    count: usize,
    position: usize,
}

impl<const N: usize> Slot<N> {
    fn prepare(
        h: &[u8],
        memory: &Allocations<'_>,
        entry: Entry,
        fresh: Option<u64>,
    ) -> Result<Option<Self>, SnapshotError> {
        let capacity = word(h, 0)? as usize;
        let count = word(h, 24)? as usize;
        let head = word(h, 16)? as usize;
        let base = word(h, 8)?;
        let Entry::Vacant(position) = entry else {
            return Err(InvalidLayout);
        };
        if count > capacity || position > count || (capacity > 0 && head >= capacity) {
            return Err(InvalidLayout);
        }
        if count >= 64 {
            return Ok(None);
        }
        let base = if capacity == 0 {
            let Some(id) = fresh else {
                return Ok(None);
            };
            if head != 0 || id == 0 || memory.contains_key(&id) {
                return Err(InvalidLayout);
            }
            id
        } else {
            let size = capacity.checked_mul(N).ok_or(InvalidLayout)?;
            if memory.get(&base).ok_or(MissingAllocation)?.len() < size {
                return Err(Truncated);
            }
            base
        };
        Ok(Some(Self {
            base,
            capacity,
            head,
            count,
            position,
        }))
    }

    fn write(self, h: &mut [u8], data: &mut Vec<u8>, row: [u8; N]) {
        let Self {
            mut capacity,
            mut head,
            count,
            position,
            base,
        } = self;
        if count == capacity {
            // 0x455f3e0 / 0x455f6f0. Allocation IDs survive resizing.
            capacity = (count * 2).max(4);
            if data.len() < capacity * N {
                data.resize(capacity * N, 0);
            }
            let first = count - head;
            if count == 0 {
                h[8..16].copy_from_slice(&base.to_le_bytes());
            } else if first <= head {
                let new_head = capacity - first;
                data.copy_within(head * N..count * N, new_head * N);
                head = new_head;
            } else if head != 0 {
                data.copy_within(..head * N, count * N);
            }
            h[..8].copy_from_slice(&(capacity as u64).to_le_bytes());
        }
        let offset = |start: usize, i: usize| (start + i) % capacity * N;
        if position <= count - position {
            let old = head;
            head = (head + capacity - 1) % capacity;
            for i in 0..position {
                let src = offset(old, i);
                data.copy_within(src..src + N, offset(head, i));
            }
        } else {
            for i in (position..count).rev() {
                let src = offset(head, i);
                data.copy_within(src..src + N, offset(head, i + 1));
            }
        }
        let dest = offset(head, position);
        data[dest..dest + N].copy_from_slice(&row);
        h[16..24].copy_from_slice(&(head as u64).to_le_bytes());
        h[24..32].copy_from_slice(&((count + 1) as u64).to_le_bytes());
    }
}

/// Allocation IDs identify distinct buffers in a consistent snapshot.
/// Supply two unused IDs for nonempty codes. Rejections preserve membership
/// and do not model representation changes during entry lookup.
/// Errors and unsupported writes leave both indexes untouched.
pub fn register(
    state: &mut [u8],
    user: Address,
    requested: &str,
    reward: Option<&[u8]>,
    memory: &mut BTreeMap<u64, Vec<u8>>,
    copies: Copies,
) -> Result<Outcome, SnapshotError> {
    register_with_buffers(state, user, requested, reward, memory, copies, [None, None])
}

/// Register with optional fresh allocation IDs for the address and code
/// rings respectively. Only zero-capacity rings consume these IDs.
/// If either required ID is absent the write remains unsupported.
pub fn register_with_buffers(
    state: &mut [u8],
    user: Address,
    requested: &str,
    reward: Option<&[u8]>,
    memory: &mut BTreeMap<u64, Vec<u8>>,
    copies: Copies,
    buffers: [Option<u64>; 2],
) -> Result<Outcome, SnapshotError> {
    let view: Allocations = memory.iter().map(|(&k, v)| (k, v.as_slice())).collect();
    let reply = registration_reply(state, &user, requested, reward, &view)?;
    if reply.error.is_some() {
        return Ok(Outcome::Reply(reply));
    }
    drop(view);
    Ok(
        if insert_deques(state, user, requested, 0, memory, copies, buffers)? {
            Outcome::Reply(reply)
        } else {
            Outcome::NeedsGrowthOrTree
        },
    )
}

#[derive(Debug, PartialEq, Eq)]
pub enum ModifyOutcome {
    Complete(crate::Status),
    /// Requires old-code removal and preservation of the existing record.
    ExistingReferrer,
    NeedsStorageOrTree,
}

/// Nonzero mode of 0x3c193d0 for vacant addresses in paired deques.
/// No authorization or volume lookup. Only Complete(Accepted) writes.
pub fn modify_with_buffers(
    state: &mut [u8],
    user: Address,
    requested: &str,
    quota: u64,
    memory: &mut BTreeMap<u64, Vec<u8>>,
    copies: Copies,
    buffers: [Option<u64>; 2],
) -> Result<ModifyOutcome, SnapshotError> {
    use crate::Status;
    use ModifyOutcome::*;
    if requested.len() > 100 {
        return Ok(Complete(Status::CodeTooLong));
    }
    let a = state.get(0xf8..).ok_or(Truncated)?;
    if word(a, 0)? == 1 << 63 {
        return Ok(NeedsStorageOrTree);
    }
    let view: Allocations = memory.iter().map(|(&k, v)| (k, v.as_slice())).collect();
    if matches!(referrer(a, &view, &user)?, Entry::Occupied(_)) {
        return Ok(ExistingReferrer);
    }
    // At 64 a miss converts the first index even on a code collision.
    if word(a, 24)? >= 64 {
        return Ok(NeedsStorageOrTree);
    }
    let b = a.get(32..).ok_or(Truncated)?;
    if word(b, 0)? == 1 << 63 {
        return Ok(NeedsStorageOrTree);
    }
    if matches!(code(b, &view, requested)?, Entry::Occupied(_)) {
        return Ok(Complete(Status::CodeTaken));
    }
    drop(view);
    Ok(
        if insert_deques(state, user, requested, quota, memory, copies, buffers)? {
            Complete(Status::Accepted)
        } else {
            NeedsStorageOrTree
        },
    )
}

fn insert_deques(
    state: &mut [u8],
    user: Address,
    requested: &str,
    quota: u64,
    memory: &mut BTreeMap<u64, Vec<u8>>,
    copies: Copies,
    buffers: [Option<u64>; 2],
) -> Result<bool, SnapshotError> {
    let view: Allocations = memory.iter().map(|(&k, v)| (k, v.as_slice())).collect();
    let (a, b) = state[0xf8..].split_at_mut(32);
    if word(a, 0)? == 1 << 63 || word(b, 0)? == 1 << 63 {
        return Ok(false);
    }
    let Some(left) = Slot::<104>::prepare(a, &view, referrer(a, &view, &user)?, buffers[0])? else {
        return Ok(false);
    };
    let Some(right) = Slot::<48>::prepare(b, &view, code(b, &view, requested)?, buffers[1])? else {
        return Ok(false);
    };
    if left.base == right.base {
        return Err(InvalidLayout);
    }
    let pair = rows(user, requested, quota, copies)?;
    if !requested.is_empty() {
        if [copies.key, copies.value]
            .iter()
            .any(|id| view.contains_key(id) || *id == left.base || *id == right.base)
        {
            return Err(InvalidLayout);
        }
        for id in [copies.key, copies.value] {
            memory.insert(id, requested.as_bytes().to_vec());
        }
    }
    let (x, y) = (left.base, right.base);
    left.write(a, memory.entry(x).or_default(), pair.referrer);
    right.write(b, memory.entry(y).or_default(), pair.code);
    Ok(true)
}

pub mod threshold;
pub mod occupied;
