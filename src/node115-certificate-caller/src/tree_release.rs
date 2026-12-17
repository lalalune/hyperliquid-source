//! Complete the two tree handoffs in retained block destruction.
use super::{OwnerEvent, Release, RetainedRow};
use std::collections::{BTreeMap, BTreeSet};

impl RetainedRow<'_> {
    /// Ordered (address, size) storage calls within the last block release,
    /// before releasing its weak reference. Supply initialized node snapshots
    /// keyed by their original nonzero addresses. Missing links, repeated
    /// ownership and inconsistent counts reject the whole projection.
    /// No addresses are dereferenced. This assumes normal destructor returns.
    pub fn block_storage(&self, nodes: &BTreeMap<u64, &[u8]>) -> Option<Vec<(u64, usize)>> {
        let mut events = Vec::new();
        self.expand_release(OwnerEvent::BlockContents, |event| events.push(event));
        let mut storage = Vec::new();
        let mut seen = BTreeSet::new();
        for event in events {
            let (offset, parent_at, leaf) = match event {
                Release::Storage { address, size } => {
                    storage.push((address, size));
                    continue;
                }
                Release::CertificateTree { offset } => (offset, 0, 0x400),
                Release::TimeoutTree { offset } => (offset, 0x370, 0x458),
                Release::AttachmentContents => unreachable!(),
            };
            let word =
                |bytes: &[u8], i: usize| u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
            let root = word(self.owner, offset);
            let mut remaining = word(self.owner, offset + 16);
            if root == 0 {
                if remaining != 0 {
                    return None;
                }
                continue;
            }
            // Leftmost descent, then the following sibling at each ascent.
            // Draining the final right spine includes the root, even if empty.
            let mut stack = vec![(root, word(self.owner, offset + 8), 0, 0usize, false)];
            while let Some((id, height, parent, edge, done)) = stack.pop() {
                if done {
                    storage.push((id, if height == 0 { leaf } else { leaf + 96 }));
                    continue;
                }
                if id == 0 || !seen.insert(id) {
                    return None;
                }
                let node = *nodes.get(&id)?;
                let header = node.get(..leaf)?;
                let len = u16::from_le_bytes(header[leaf - 2..].try_into().unwrap());
                if len > 11
                    || word(header, parent_at) != parent
                    || (parent != 0 && header[leaf - 4..leaf - 2] != (edge as u16).to_le_bytes())
                {
                    return None;
                }
                remaining = remaining.checked_sub(u64::from(len))?;
                stack.push((id, height, parent, edge, true));
                if height != 0 {
                    let edges = node.get(leaf..leaf + 8 * (usize::from(len) + 1))?;
                    for i in (0..=usize::from(len)).rev() {
                        stack.push((word(edges, 8 * i), height - 1, id, i, false));
                    }
                }
            }
            if remaining != 0 {
                return None;
            }
        }
        Some(storage)
    }
}
