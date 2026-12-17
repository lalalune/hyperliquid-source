//! Admission before the vote-store lookup at #115 0x368bca7.
use super::{EpochLookup, InvalidView, word};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// The caller sends status 0x9b to 0x36dae30.
    MissingEpoch,
    NonMember,
    Member,
}

impl EpochLookup<'_> {
    /// Check a validator key in the selected active epoch. A missing member
    /// skips insertion silently. Requires sorted ring spans or a valid B-tree.
    pub fn admit<'a>(
        &self,
        key: &[u8; 32],
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
    ) -> Result<Admission, InvalidView> {
        use Admission::*;
        let Self::Selected { members: map, .. } = self else {
            return Ok(MissingEpoch);
        };
        let bounds = InvalidView::Bounds;
        let storage = |ptr| {
            if ptr == 0 {
                Err(bounds)
            } else {
                resolve(ptr).ok_or(bounds)
            }
        };
        let cap = word(*map, 0);
        let mut address = word(*map, 8);
        let mut position = word(*map, 16);
        if cap == 1 << 63 {
            if address == 0 {
                return Ok(NonMember);
            }
            loop {
                let node = storage(address)?;
                let count =
                    u16::from_le_bytes(node.get(0x482..0x484).ok_or(bounds)?.try_into().unwrap())
                        as usize;
                if count > 11 {
                    return Err(bounds);
                }
                let keys = node[..count * 32].as_chunks::<32>().0;
                let edge = match keys.binary_search(key) {
                    Ok(_) => return Ok(Member),
                    Err(i) => i,
                };
                if position == 0 {
                    return Ok(NonMember);
                }
                position -= 1;
                let offset = 0x488 + edge * 8;
                address = word(node.get(..offset + 8).ok_or(bounds)?, offset);
            }
        }
        let live = word(*map, 24);
        if live == 0 {
            return Ok(NonMember);
        }
        let start = position.checked_sub(cap).unwrap_or(position);
        if live > cap || start >= cap {
            return Err(bounds);
        }
        let size = usize::try_from(cap)
            .map_err(|_| bounds)?
            .checked_mul(104)
            .ok_or(bounds)?;
        let rows = storage(address)?
            .get(..size)
            .ok_or(bounds)?
            .as_chunks::<104>()
            .0;
        let (front, back) = rows.split_at(start as usize);
        let first = back.len().min(live as usize);
        let wrapped = &front[..live as usize - first];
        let span = if wrapped
            .first()
            .is_some_and(|row| &row[..32] <= key.as_slice())
        {
            wrapped
        } else {
            &back[..first]
        };
        Ok(if span.binary_search_by(|row| row[..32].cmp(key)).is_ok() {
            Member
        } else {
            NonMember
        })
    }
}

#[test]
fn invalid_member_storage_is_distinct_from_nonmembership() {
    let mut bytes = [0; 0x484];
    let check = |fields: [u64; 4], storage: &[u8]| {
        let mut members = [0; 48];
        for (slot, value) in members.chunks_exact_mut(8).zip(fields) {
            slot.copy_from_slice(&value.to_le_bytes());
        }
        EpochLookup::Selected {
            epoch: 77,
            members: &members,
        }
        .admit(&[0; 32], |_| Some(storage))
    };
    let bad = Err(InvalidView::Bounds);
    assert_eq!(check([1, 1, 0, 1], &bytes[..103]), bad);
    assert_eq!(check([1, 1, 0, 2], &bytes), bad);
    assert_eq!(check([1, 0, 0, 1], &bytes), bad);
    assert_eq!(check([1 << 63, 1, 1, 1], &bytes), bad);
    bytes[0x482] = 12;
    assert_eq!(check([1 << 63, 1, 0, 12], &bytes), bad);
}
