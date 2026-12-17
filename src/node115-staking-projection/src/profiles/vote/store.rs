//! Admission before 0x368c02f. The outer header starts at state + 24.
//! Addresses are tokens in an immutable caller-provided view, never pointers.
mod count;
mod submit;
pub mod quorum;
pub mod acquire;
use super::TREE;
pub use count::{allows_member, pending_votes};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidStore;

type Result<T> = core::result::Result<T, InvalidStore>;

fn word(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(at..at + 8)
            .ok_or(InvalidStore)?
            .try_into()
            .unwrap(),
    ))
}

fn slots(node: &[u8], at: usize) -> Result<usize> {
    let n = u16::from_le_bytes(
        node.get(at..at + 2)
            .ok_or(InvalidStore)?
            .try_into()
            .unwrap(),
    );
    if n > 11 {
        return Err(InvalidStore);
    }
    Ok(n as usize)
}

fn load<'a>(addr: u64, view: &impl Fn(u64) -> Option<&'a [u8]>) -> Result<&'a [u8]> {
    view(addr).ok_or(InvalidStore)
}

// Only sorted live spans are supported. Slot zero wins a wrapped pivot tie.
// Other equal keys select the last equal slot within the searched span.
fn find<'a>(
    header: &[u8],
    epoch: u64,
    view: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<Option<&'a [u8]>> {
    let cap = word(header, 0)?;
    let root = word(header, 8)?;
    let head = word(header, 16)?;
    if cap == TREE {
        if root != 0 && head > 63 {
            return Err(InvalidStore);
        }
        if root == 0 {
            return Ok(None);
        }
        let mut node = load(root, view)?;
        for level in (0..=head).rev() {
            let n = slots(node, 0x21a)?;
            let mut i = 0;
            while i < n {
                match word(node, 8 + 8 * i)?.cmp(&epoch) {
                    core::cmp::Ordering::Less => i += 1,
                    core::cmp::Ordering::Equal => return Ok(Some(&node[96 + 40 * i..])),
                    core::cmp::Ordering::Greater => break,
                }
            }
            if level == 0 {
                break;
            }
            node = load(word(node, 0x220 + 8 * i)?, view)?;
        }
        return Ok(None);
    }
    let len = word(header, 24)?;
    if len == 0 {
        return Ok(None);
    }
    if head >= cap || len > cap {
        return Err(InvalidStore);
    }
    let data = load(root, view)?;
    let slot = |i: u64| {
        let off =
            usize::try_from(i.checked_mul(48).ok_or(InvalidStore)?).map_err(|_| InvalidStore)?;
        data.get(off..).ok_or(InvalidStore)
    };
    let split = cap - head;
    let (mut lo, mut hi) = if len <= split {
        (head, head + len)
    } else {
        match word(data, 0)?.cmp(&epoch) {
            core::cmp::Ordering::Equal => return Ok(Some(data.get(8..).ok_or(InvalidStore)?)),
            core::cmp::Ordering::Less => (0, len - split),
            core::cmp::Ordering::Greater => (head, cap),
        }
    };
    let start = lo;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if word(slot(mid)?, 0)? <= epoch {
            lo = mid + 1
        } else {
            hi = mid
        }
    }
    if lo > start {
        let row = slot(lo - 1)?;
        if word(row, 0)? == epoch {
            return Ok(Some(&row[8..]));
        }
    }
    Ok(None)
}

/// For an admitted member, decide whether to acquire an entry. A nonempty
/// inner store bypasses the count even if its pending flag is clear.
/// The lazy argument supplies 0x4352850's result for this member.
pub fn allows_entry<'a>(
    header: &[u8],
    epoch: u64,
    view: impl Fn(u64) -> Option<&'a [u8]>,
    count: impl FnOnce() -> Result<u64>,
) -> Result<bool> {
    if let Some(inner) = find(header, epoch, &view)? {
        if word(inner, 0)? != TREE {
            if word(inner, 24)? != 0 {
                return Ok(true);
            }
        } else {
            let mut addr = word(inner, 8)?;
            if addr != 0 {
                if word(inner, 16)? > 63 {
                    return Err(InvalidStore);
                }
                for level in (0..=word(inner, 16)?).rev() {
                    let node = load(addr, &view)?;
                    if slots(node, 0x2ca)? != 0 {
                        return Ok(true);
                    }
                    if level == 0 {
                        break;
                    }
                    addr = word(node, 0x2d0)?;
                }
            }
        }
    }
    Ok(count()? < 2200)
}
