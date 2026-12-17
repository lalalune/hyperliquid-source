//! Native snapshot reads for the two unregister gates in #115 0x3c3d480.
//! Independently authored; opaque addresses are resolved to stable byte slices.
//! Usable by path without changing the evidence-pinned logical crate root.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Blocked,
    MissingValidator,
    Ready { related_key: [u8; 20] },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bounds;

fn word(bytes: &[u8], offset: usize) -> Result<u64, Bounds> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or(Bounds)?
            .try_into()
            .unwrap(),
    ))
}

struct Layout {
    row: usize,
    value: usize,
    keys: usize,
    count: usize,
    children: usize,
}
const BLOCKING: Layout = Layout {
    row: 64,
    value: 40,
    keys: 0x1c0,
    count: 0x29e,
    children: 0x2a0,
};
const VALIDATOR: Layout = Layout {
    row: 112,
    value: 88,
    keys: 0x3d0,
    count: 0x4ae,
    children: 0x4b0,
};

fn lookup<'a>(
    map: &[u8; 32],
    key: &[u8; 20],
    layout: &Layout,
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<Option<&'a [u8]>, Bounds> {
    let capacity = word(map, 0)?;
    let mut address = word(map, 8)?;
    let position = word(map, 16)?;
    let storage = |ptr| {
        if ptr == 0 {
            Err(Bounds)
        } else {
            resolve(ptr).ok_or(Bounds)
        }
    };
    if capacity == 1 << 63 {
        if address == 0 {
            return Ok(None);
        }
        // Local resource bound, not a native error condition.
        if position > 64 {
            return Err(Bounds);
        }
        let mut height = position;
        loop {
            let node = storage(address)?;
            let count = u16::from_le_bytes(
                node.get(layout.count..layout.count + 2)
                    .ok_or(Bounds)?
                    .try_into()
                    .unwrap(),
            ) as usize;
            if count > 11 {
                return Err(Bounds);
            }
            let mut edge = 0;
            while edge < count {
                let start = layout.keys + edge * 20;
                let stored = node.get(start..start + 20).ok_or(Bounds)?;
                match key.as_slice().cmp(stored) {
                    core::cmp::Ordering::Equal => {
                        let start = 8 + edge * layout.value;
                        return Ok(Some(node.get(start..start + layout.value).ok_or(Bounds)?));
                    }
                    core::cmp::Ordering::Less => break,
                    core::cmp::Ordering::Greater => edge += 1,
                }
            }
            if height == 0 {
                return Ok(None);
            }
            address = word(node, layout.children + edge * 8)?;
            height -= 1;
        }
    }
    let live = usize::try_from(word(map, 24)?).map_err(|_| Bounds)?;
    if live == 0 {
        return Ok(None);
    }
    let cap = usize::try_from(capacity).map_err(|_| Bounds)?;
    let raw_head = usize::try_from(position).map_err(|_| Bounds)?;
    let head = raw_head.checked_sub(cap).unwrap_or(raw_head);
    if live > cap || head >= cap {
        return Err(Bounds);
    }
    let rows = storage(address)?
        .get(..cap.checked_mul(layout.row).ok_or(Bounds)?)
        .ok_or(Bounds)?;
    let split = cap - head;
    let row_key = |logical: usize| {
        let physical = if logical < split {
            head + logical
        } else {
            logical - split
        };
        &rows[physical * layout.row..physical * layout.row + 20]
    };
    // The physical-zero equality shortcut precedes the upper-bound search.
    let selected = if live > split && row_key(split) == key {
        Some(split)
    } else {
        let (mut low, mut high) = (0, live);
        while low < high {
            let middle = low + (high - low) / 2;
            if row_key(middle) <= key {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if low != 0 && row_key(low - 1) == key {
            Some(low - 1)
        } else {
            None
        }
    };
    let Some(index) = selected else {
        return Ok(None);
    };
    // The caller uses the original head, subtracting capacity exactly once.
    let sum = raw_head.checked_add(index).ok_or(Bounds)?;
    let slot = sum.checked_sub(cap).unwrap_or(sum);
    if slot >= cap {
        return Err(Bounds);
    }
    let start = slot * layout.row + 24;
    Ok(Some(rows.get(start..start + layout.value).ok_or(Bounds)?))
}

/// Read descriptors at state +0x110 and +0xd0, in that order. A nonzero
/// blocking value word +0x20 returns before any validator storage is resolved.
/// Ready copies the twenty-byte related key at validator value +0x3c.
///
/// Assumes sorted ring spans and valid tree order/links. Does not mutate state,
/// remove entries, run diagnostics, or reproduce the native result ABI.
/// Bounds is an adapter error, not native malformed-memory behavior.
pub fn inspect<'a>(
    blocking: &[u8; 32],
    validators: &[u8; 32],
    action_key: &[u8; 20],
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<Decision, Bounds> {
    if let Some(value) = lookup(blocking, action_key, &BLOCKING, &resolve)? {
        if word(value, 0x20)? != 0 {
            return Ok(Decision::Blocked);
        }
    }
    let Some(value) = lookup(validators, action_key, &VALIDATOR, &resolve)? else {
        return Ok(Decision::MissingValidator);
    };
    Ok(Decision::Ready {
        related_key: value[0x3c..0x50].try_into().unwrap(),
    })
}
