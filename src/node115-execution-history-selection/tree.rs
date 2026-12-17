//! Tree-history membership for the two initialized B-tree layouts used by 0x2af6580.
//! Addresses are keys into a borrowed offline image, never process pointers.
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug)]
pub enum History {
    First,
    Second,
}
impl History {
    fn width(self) -> usize {
        match self {
            Self::First => 24,
            Self::Second => 72,
        }
    }
    fn length_offset(self) -> usize {
        0x60 + 11 * self.width() + 2
    }
}
#[derive(Debug, Eq, PartialEq)]
pub enum TreeError {
    MissingNode(u64),
    InvalidImage,
    InconsistentLength,
}
#[derive(Debug, Eq, PartialEq)]
pub struct Member<'a> {
    pub key: u64,
    pub value: &'a [u8],
}

type Nodes<'a> = BTreeMap<u64, &'a [u8]>;
fn image<'a>(nodes: &Nodes<'a>, addr: u64) -> Result<&'a [u8], TreeError> {
    nodes
        .get(&addr)
        .copied()
        .ok_or(TreeError::MissingNode(addr))
}
fn word<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], TreeError> {
    data.get(offset..offset + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(TreeError::InvalidImage)
}
fn length(kind: History, data: &[u8]) -> Result<usize, TreeError> {
    let count = usize::from(u16::from_le_bytes(word(data, kind.length_offset())?));
    if count > 11 {
        return Err(TreeError::InvalidImage);
    }
    Ok(count)
}
fn child(kind: History, data: &[u8], index: usize) -> Result<u64, TreeError> {
    let offset = kind.length_offset() + 6 + 8 * index;
    Ok(u64::from_le_bytes(word(data, offset)?))
}

/// Consume the declared reverse iterator length, stopping at the first key at or below the
/// unsigned cutoff. Internal separator keys have associated values and participate in selection.
/// A nonempty iterator starts at a parentless root.
pub fn select_tree<'a>(
    kind: History,
    nodes: &Nodes<'a>,
    root: u64,
    height: usize,
    remaining: usize,
    cutoff: Option<u64>,
) -> Result<Vec<Member<'a>>, TreeError> {
    let mut selected = Vec::new();
    if remaining == 0 {
        return Ok(selected);
    }
    if root == 0 || height >= nodes.len() {
        return Err(TreeError::InvalidImage);
    }
    let mut addr = root;
    let mut depth = height;
    let root_bytes = image(nodes, root)?;
    if u64::from_le_bytes(word(root_bytes, 0)?) != 0 {
        return Err(TreeError::InvalidImage);
    }
    let mut edge = length(kind, root_bytes)?;
    for _ in 0..remaining {
        // On first use descend the right spine. After a separator descend its left subtree.
        while depth > 0 {
            let next = child(kind, image(nodes, addr)?, edge)?;
            let bytes = image(nodes, next)?;
            let parent = u64::from_le_bytes(word(bytes, 0)?);
            let slot = usize::from(u16::from_le_bytes(word(bytes, kind.length_offset() - 2)?));
            if next == 0 || parent != addr || slot != edge {
                return Err(TreeError::InvalidImage);
            }
            addr = next;
            edge = length(kind, bytes)?;
            depth -= 1;
        }
        while edge == 0 {
            if depth >= height {
                return Err(TreeError::InconsistentLength);
            }
            let bytes = image(nodes, addr)?;
            let parent = u64::from_le_bytes(word(bytes, 0)?);
            edge = usize::from(u16::from_le_bytes(word(bytes, kind.length_offset() - 2)?));
            let parent_bytes = image(nodes, parent)?;
            if edge > length(kind, parent_bytes)? || child(kind, parent_bytes, edge)? != addr {
                return Err(TreeError::InvalidImage);
            }
            addr = parent;
            depth += 1;
        }
        edge -= 1;
        let bytes = image(nodes, addr)?;
        let key = u64::from_le_bytes(word(bytes, 8 + edge * 8)?);
        if cutoff.is_some_and(|bound| key <= bound) {
            break;
        }
        let start = 0x60 + edge * kind.width();
        let value = bytes
            .get(start..start + kind.width())
            .ok_or(TreeError::InvalidImage)?;
        if matches!(kind, History::First) || u64::from_le_bytes(word(value, 0x28)?) != 0 {
            selected.push(Member { key, value });
        }
    }
    Ok(selected)
}

/// Forward candidates from the tree arm at state+0xe58, before sorting,
/// deduplication or exclusion. The node's own ordering keys are separate.
/// As in the producer, a null root suppresses the stored count.
pub fn owner_tree_candidates(
    nodes: &BTreeMap<u64, &[u8]>,
    root: u64,
    height: usize,
    remaining: usize,
) -> Result<Vec<[u8; 20]>, TreeError> {
    let mut keys = Vec::new();
    if root == 0 || remaining == 0 {
        return Ok(keys);
    }
    if height >= nodes.len() || u64::from_le_bytes(word(image(nodes, root)?, 0)?) != 0 {
        return Err(TreeError::InvalidImage);
    }
    let mut addr = root;
    let mut edge = 0;
    let mut depth = height;
    for _ in 0..remaining {
        // Initially follow child zero. After a separator enter its right
        // subtree, then keep following child zero down to the next leaf.
        while depth > 0 {
            let parent = image(nodes, addr)?;
            let next = u64::from_le_bytes(word(parent, 0x4b0 + 8 * edge)?);
            let child = image(nodes, next)?;
            if next == 0
                || u64::from_le_bytes(word(child, 0)?) != addr
                || usize::from(u16::from_le_bytes(word(child, 0x4ac)?)) != edge
            {
                return Err(TreeError::InvalidImage);
            }
            addr = next;
            edge = 0;
            depth -= 1;
        }
        loop {
            let node = image(nodes, addr)?;
            let count = usize::from(u16::from_le_bytes(word(node, 0x4ae)?));
            if count > 11 || edge > count {
                return Err(TreeError::InvalidImage);
            }
            if edge < count {
                keys.push(word(node, 8 + edge * 0x58 + 0x3c)?);
                edge += 1;
                break;
            }
            if depth == height {
                return Err(TreeError::InconsistentLength);
            }
            edge = usize::from(u16::from_le_bytes(word(node, 0x4ac)?));
            addr = u64::from_le_bytes(word(node, 0)?);
            depth += 1;
        }
    }
    Ok(keys)
}
