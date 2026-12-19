//! #115 0x4352850. Count pairs containing the member across pending epochs.
use super::{allows_entry, load, slots, word, InvalidStore, Result, TREE};

#[derive(Clone, Copy)]
enum Rows {
    Epoch,
    Pair,
}

impl Rows {
    fn visit<'a>(
        self,
        header: &[u8],
        view: &impl Fn(u64) -> Option<&'a [u8]>,
        mut f: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let cap = word(header, 0)?;
        let addr = word(header, 8)?;
        let head = word(header, 16)?;
        let mut left = word(header, 24)?;
        if left == 0 || (cap == TREE && addr == 0) {
            return Ok(());
        }
        if cap == TREE {
            if head > 63 {
                return Err(InvalidStore);
            }
            self.walk(addr, head, 0, None, &mut left, view, &mut f)?;
            return if left == 0 { Ok(()) } else { Err(InvalidStore) };
        }
        let (stride, skip) = match self {
            Self::Epoch => (48, 8),
            Self::Pair => (64, 0),
        };
        // Epoch 0x368bf73 and pair 0x435299d subtract capacity once.
        // Keep the bounds check below for heads still outside the ring.
        let head = head.checked_sub(cap).unwrap_or(head);
        let buf = ring(load(addr, view)?, cap, head, left, stride)?;
        for i in 0..left {
            let offset = ((head + i) % cap) as usize * stride;
            f(&buf[offset + skip..offset + stride])?;
        }
        Ok(())
    }

    // The native iterators follow parent links on ascent. For a consistent
    // tree, recursive in-order traversal yields the same remaining prefix.
    #[allow(clippy::too_many_arguments)]
    fn walk<'a>(
        self,
        addr: u64,
        height: u64,
        expected_parent: u64,
        expected_edge: Option<usize>,
        left: &mut u64,
        view: &impl Fn(u64) -> Option<&'a [u8]>,
        f: &mut impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if addr == 0 {
            return Err(InvalidStore);
        }
        let node = load(addr, view)?;
        let (parent_at, edge, start, width) = match self {
            Self::Epoch => (0, 0x220, 96, 40),
            Self::Pair => (0x2c0, 0x2d0, 0, 64),
        };
        if word(node, parent_at)? != expected_parent {
            return Err(InvalidStore);
        }
        if let Some(want) = expected_edge {
            let got = u16::from_le_bytes(
                node.get(edge - 8..edge - 6)
                    .ok_or(InvalidStore)?
                    .try_into()
                    .unwrap(),
            ) as usize;
            if got != want {
                return Err(InvalidStore);
            }
        }
        let n = slots(node, edge - 6)?;
        for i in 0..=n {
            if *left == 0 {
                break;
            }
            if height != 0 {
                self.walk(
                    word(node, edge + i * 8)?,
                    height - 1,
                    addr,
                    Some(i),
                    left,
                    view,
                    f,
                )?;
            }
            if i < n && *left != 0 {
                let offset = start + i * width;
                f(node.get(offset..offset + width).ok_or(InvalidStore)?)?;
                *left -= 1;
            }
        }
        Ok(())
    }
}

fn ring(data: &[u8], cap: u64, head: u64, len: u64, stride: usize) -> Result<&[u8]> {
    if head >= cap || len > cap || cap > (data.len() / stride) as u64 {
        return Err(InvalidStore);
    }
    Ok(data)
}

fn contains<'a>(
    pair: &[u8],
    key: &[u8; 32],
    view: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<bool> {
    let cap = word(pair, 0)?;
    let addr = word(pair, 8)?;
    let head = word(pair, 16)?;
    if cap == TREE {
        if addr == 0 {
            return Ok(false);
        }
        if head > 63 {
            return Err(InvalidStore);
        }
        let mut node = load(addr, view)?;
        for level in (0..=head).rev() {
            let n = slots(node, 0x16a)?;
            let mut i = 0;
            while i < n && &node[32 * i..32 * i + 32] < key.as_slice() {
                i += 1
            }
            if i < n && &node[32 * i..32 * i + 32] == key {
                return Ok(true);
            }
            if level == 0 {
                break;
            }
            node = load(word(node, 0x170 + 8 * i)?, view)?;
        }
        return Ok(false);
    }
    let len = word(pair, 24)?;
    if len == 0 {
        return Ok(false);
    }
    let buf = ring(load(addr, view)?, cap, head, len, 32)?;
    let mut low = 0;
    let mut high = len;
    while low < high {
        let mid = low + (high - low) / 2;
        let at = ((head + mid) % cap) as usize * 32;
        match buf[at..at + 32].cmp(key) {
            core::cmp::Ordering::Equal => return Ok(true),
            core::cmp::Ordering::Less => low = mid + 1,
            core::cmp::Ordering::Greater => high = mid,
        }
    }
    Ok(false)
}

/// Count once per matching first set, including repeated votes across
/// different pairs. Requires ordered live keys and consistent tree links.
pub fn pending_votes<'a>(
    header: &[u8],
    key: &[u8; 32],
    view: impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<u64> {
    let mut total = 0u64;
    Rows::Epoch.visit(header, &view, |row| {
        if row[32] == 0 {
            return Ok(());
        }
        let mut hits = 0u64;
        Rows::Pair.visit(row, &view, |pair| {
            hits += u64::from(contains(pair, key, &view)?);
            Ok(())
        })?;
        total = total.saturating_add(hits);
        Ok(())
    })?;
    Ok(total)
}

/// Call after active membership and before acquiring the mutable entry.
pub fn allows_member<'a>(
    header: &[u8],
    epoch: u64,
    key: &[u8; 32],
    view: impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<bool> {
    allows_entry(header, epoch, &view, || pending_votes(header, key, &view))
}
