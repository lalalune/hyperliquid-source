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
        if capacity == 0 || count >= 64 {
            return Ok(None);
        }
        let size = capacity.checked_mul(N).ok_or(InvalidLayout)?;
        if memory.get(&base).ok_or(MissingAllocation)?.len() < size {
            return Err(Truncated);
        }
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
            ..
        } = self;
        if count == capacity {
            // 0x455f3e0 / 0x455f6f0. Allocation IDs survive resizing.
            capacity = (count * 2).max(4);
            if data.len() < capacity * N {
                data.resize(capacity * N, 0);
            }
            let first = count - head;
            if first <= head {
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
    let view: Allocations = memory.iter().map(|(&k, v)| (k, v.as_slice())).collect();
    let reply = registration_reply(state, &user, requested, reward, &view)?;
    if reply.error.is_some() {
        return Ok(Outcome::Reply(reply));
    }
    let (a, b) = state[0xf8..].split_at_mut(32);
    if word(a, 0)? == 1 << 63 || word(b, 0)? == 1 << 63 {
        return Ok(Outcome::NeedsGrowthOrTree);
    }
    let Some(left) = Slot::<104>::prepare(a, &view, referrer(a, &view, &user)?)? else {
        return Ok(Outcome::NeedsGrowthOrTree);
    };
    let Some(right) = Slot::<48>::prepare(b, &view, code(b, &view, requested)?)? else {
        return Ok(Outcome::NeedsGrowthOrTree);
    };
    if left.base == right.base {
        return Err(InvalidLayout);
    }
    let pair = rows(user, requested, 0, copies)?;
    if !requested.is_empty() {
        if view.contains_key(&copies.key) || view.contains_key(&copies.value) {
            return Err(InvalidLayout);
        }
        for id in [copies.key, copies.value] {
            memory.insert(id, requested.as_bytes().to_vec());
        }
    }
    let (x, y) = (left.base, right.base);
    left.write(a, memory.get_mut(&x).unwrap(), pair.referrer);
    right.write(b, memory.get_mut(&y).unwrap(), pair.code);
    Ok(Outcome::Reply(reply))
}
