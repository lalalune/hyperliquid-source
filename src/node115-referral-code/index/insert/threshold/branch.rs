//! Stage a height-one tree write before committing either index.
use super::*;
use core::cmp::Ordering;

pub(super) struct Write {
    nodes: BTreeMap<u64, Vec<u8>>,
    pub extra: Option<u64>,
}
impl Write {
    pub fn apply(self, header: &mut [u8], memory: &mut BTreeMap<u64, Vec<u8>>) {
        memory.extend(self.nodes);
        let count = word(header, 24).unwrap();
        put(header, 24, count + 1);
    }
}
impl Layout {
    fn unpack(&self, node: &[u8]) -> Result<Vec<Vec<u8>>, SnapshotError> {
        let n = u16::from_le_bytes(node[self.leaf - 2..self.leaf].try_into().unwrap()) as usize;
        if !(1..=11).contains(&n) {
            return Err(InvalidLayout);
        }
        let size = if self.width == 20 { 80 } else { 20 };
        Ok((0..n)
            .map(|i| {
                let mut row = vec![0; self.stride];
                let key = self.key + i * self.width;
                let value = self.value + i * size;
                row[..self.width].copy_from_slice(&node[key..key + self.width]);
                row[24..24 + size].copy_from_slice(&node[value..value + size]);
                row
            })
            .collect())
    }
    pub(super) fn stage(
        &self,
        header: &[u8],
        view: &Allocations<'_>,
        row: &[u8],
        extra: Option<u64>,
        cmp: impl Fn(&[u8]) -> Result<Ordering, SnapshotError>,
    ) -> Result<Option<Write>, SnapshotError> {
        if word(header, 16)? != 1 {
            return Ok(None);
        }
        let root = word(header, 8)?;
        let read = |id: u64, n: usize| -> Result<&[u8], SnapshotError> {
            if id == 0 {
                return Err(InvalidLayout);
            }
            view.get(&id)
                .ok_or(MissingAllocation)?
                .get(..n)
                .ok_or(Truncated)
        };
        let parent = read(root, self.leaf + 96)?;
        let mut keys = self.unpack(parent)?;
        let position = |rows: &[Vec<u8>]| {
            for (i, item) in rows.iter().enumerate() {
                match cmp(item)? {
                    Ordering::Less => (),
                    Ordering::Equal => return Err(InvalidLayout),
                    Ordering::Greater => return Ok(i),
                }
            }
            Ok(rows.len())
        };
        let edge = position(&keys)?;
        let mut children = Vec::new();
        let mut count = keys.len();
        for i in 0..=keys.len() {
            let id = word(parent, self.leaf + 8 * i)?;
            let node = read(id, self.leaf)?;
            if id == root
                || word(node, self.parent)? != root
                || node[self.leaf - 4..self.leaf - 2] != (i as u16).to_le_bytes()
            {
                return Err(InvalidLayout);
            }
            let n = u16::from_le_bytes(node[self.leaf - 2..self.leaf].try_into().unwrap());
            if !(5..=11).contains(&n) {
                return Err(InvalidLayout);
            }
            count += n as usize;
            children.push(id);
        }
        if count as u64 != word(header, 24)? {
            return Err(InvalidLayout);
        }
        let mut leaf = self.unpack(read(children[edge], self.leaf)?)?;
        let slot = position(&leaf)?;
        leaf.insert(slot, row.to_vec());
        let mut nodes = BTreeMap::new();
        let render = |items: &[Vec<u8>], index: usize| {
            let mut node = vec![0; self.leaf];
            put(&mut node, self.parent, root);
            node[self.leaf - 4] = index as u8;
            node[self.leaf - 2] = items.len() as u8;
            for (i, v) in items.iter().enumerate() {
                self.store(&mut node, i, v)
            }
            node
        };
        let split = if leaf.len() > 11 {
            let Some(id) = extra else { return Ok(None) };
            if keys.len() == 11 {
                return Ok(None);
            }
            let left = match slot {
                0..=4 | 6 => 5,
                _ => 6,
            };
            let right = leaf.split_off(left + 1);
            keys.insert(edge, leaf.pop().unwrap());
            children.insert(edge + 1, id);
            nodes.insert(id, render(&right, edge + 1));
            let mut branch = vec![0; self.leaf + 96];
            branch[self.leaf - 2] = keys.len() as u8;
            for (i, v) in keys.iter().enumerate() {
                self.store(&mut branch, i, v)
            }
            for (i, &child) in children.iter().enumerate() {
                put(&mut branch, self.leaf + i * 8, child);
                if i > edge + 1 {
                    let mut shifted = read(child, self.leaf)?.to_vec();
                    shifted[self.leaf - 4] = i as u8;
                    nodes.insert(child, shifted);
                }
            }
            nodes.insert(root, branch);
            Some(id)
        } else {
            None
        };
        nodes.insert(children[edge], render(&leaf, edge));
        Ok(Some(Write {
            nodes,
            extra: split,
        }))
    }
}
