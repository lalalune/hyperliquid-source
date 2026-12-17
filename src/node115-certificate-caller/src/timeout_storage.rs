//! Physical storage projections for the #115 timeout map writer at 0x4de66a0.
use super::TimeoutRow;

impl TimeoutRow {
    fn from_fields(key: &[u8], payload: &[u8]) -> Self {
        Self {
            key: key.try_into().unwrap(),
            value: u64::from_le_bytes(payload[..8].try_into().unwrap()),
            signature: payload[8..73].try_into().unwrap(),
        }
    }

    /// Project the queue branch at 0x58263c0 into Parent::Composite order.
    /// Each initialized snapshot slot includes both padding regions. Supply
    /// zeroes for dead storage and padding. Never read uninitialized memory.
    /// The head may also be one capacity beyond its canonical position.
    /// Invalid extents return None as a host safeguard.
    pub fn from_ring(slots: &[[u8; 104]], head: usize, live: usize) -> Option<Vec<Self>> {
        let cap = slots.len();
        if live > cap {
            return None;
        }
        if live == 0 {
            return Some(Vec::new());
        }
        let start = if head >= cap { head - cap } else { head };
        if start >= cap {
            return None;
        }
        let (prefix, suffix) = slots.split_at(start);
        Some(
            suffix
                .iter()
                .chain(prefix)
                .take(live)
                .map(|slot| Self::from_fields(&slot[..20], &slot[24..97]))
                .collect(),
        )
    }
}

fn word(bytes: &[u8], offset: usize) -> usize {
    usize::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

impl TimeoutRow {
    /// Return rows in writer order for a complete initialized snapshot.
    /// Root, parent and child handles are one-based arena positions (zero is null).
    /// Each node has a 0x458-byte header and leaves omit the child table.
    /// Only the used child pointers are required. Fill padding with zeroes.
    /// Reject inconsistent links and counts as host input errors.
    pub fn from_tree(
        nodes: &[&[u8]],
        root: usize,
        height: usize,
        count: usize,
    ) -> Option<Vec<Self>> {
        if root == 0 {
            return (count == 0).then(Vec::new);
        }
        let mut result = Vec::new();
        let mut seen = vec![false; nodes.len()];
        let mut stack = vec![(root, height, 0usize, 0usize, 0usize)];
        while let Some((id, level, parent, edge, step)) = stack.pop() {
            let slot = id.checked_sub(1)?;
            let node = *nodes.get(slot)?;
            let header = node.get(..0x458)?;
            let len = u16::from_le_bytes(header[0x456..].try_into().unwrap()) as usize;
            if step == 0 {
                if seen[slot] || len > 11 || word(header, 0x370) != parent {
                    return None;
                }
                seen[slot] = true;
                if parent != 0 && header[0x454..0x456] != (edge as u16).to_le_bytes() {
                    return None;
                }
            }
            if step > 2 * len {
                continue;
            }
            stack.push((id, level, parent, edge, step + 1));
            let i = step / 2;
            if step % 2 == 0 {
                if level != 0 {
                    let start = 0x458 + 8 * i;
                    let child = word(node.get(..start + 8)?, start);
                    stack.push((child, level - 1, id, i, 0));
                }
            } else {
                let key = 0x378 + 20 * i;
                result.push(Self::from_fields(
                    &header[key..key + 20],
                    &header[80 * i..][..73],
                ));
            }
        }
        (result.len() == count).then_some(result)
    }
}
