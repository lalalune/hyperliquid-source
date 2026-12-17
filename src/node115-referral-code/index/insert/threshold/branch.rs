//! Stage a height-one tree write before committing either index.
use super::*;
use core::cmp::Ordering;

pub(super) struct Write {
    nodes: BTreeMap<u64, Vec<u8>>,
    pub extra: Vec<u64>,
    new_root: Option<u64>,
}
impl Write {
    pub fn apply(self, header: &mut [u8], memory: &mut BTreeMap<u64, Vec<u8>>) {
        memory.extend(self.nodes);
        if let Some(id) = self.new_root {
            put(header, 8, id);
            put(header, 16, word(header, 16).unwrap() + 1);
        }
        let count = word(header, 24).unwrap();
        put(header, 24, count + 1);
    }
}
// Position of the promoted old key after inserting the incoming row.
fn separator(slot: usize) -> usize {
    match slot {
        0..=4 | 6 => 5,
        _ => 6,
    }
}
impl Layout {
    fn render(&self, items: &[Vec<u8>], children: &[u64]) -> Vec<u8> {
        let mut node = vec![0; self.leaf + if children.is_empty() { 0 } else { 96 }];
        node[self.leaf - 2] = items.len() as u8;
        for (i, v) in items.iter().enumerate() {
            self.store(&mut node, i, v);
        }
        for (i, &id) in children.iter().enumerate() {
            put(&mut node, self.leaf + i * 8, id);
        }
        node
    }
    fn link(&self, node: &mut [u8], parent: u64, index: usize) {
        put(node, self.parent, parent);
        node[self.leaf - 4..self.leaf - 2].copy_from_slice(&(index as u16).to_le_bytes());
    }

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
        reserve: Nodes,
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
        let mut write = Write {
            nodes: BTreeMap::new(),
            extra: Vec::new(),
            new_root: None,
        };
        if leaf.len() <= 11 {
            let mut left_node = self.render(&leaf, &[]);
            self.link(&mut left_node, root, edge);
            write.nodes.insert(children[edge], left_node);
            return Ok(Some(write));
        }
        let Some(id) = extra else { return Ok(None) };
        write.extra.push(id);
        let right = leaf.split_off(separator(slot) + 1);
        keys.insert(edge, leaf.pop().unwrap());
        write.nodes.insert(children[edge], self.render(&leaf, &[]));
        write.nodes.insert(id, self.render(&right, &[]));
        children.insert(edge + 1, id);
        let mut branches = vec![];
        if keys.len() > 11 {
            let [sibling, new_root, ..] = reserve;
            if sibling == 0 || new_root == 0 {
                return Ok(None);
            }
            write.extra.extend([sibling, new_root]);
            write.new_root = Some(new_root);
            let mid = separator(edge);
            let right_keys = keys.split_off(mid + 1);
            let right_children = children.split_off(mid + 1);
            let promoted = keys.pop().unwrap();
            write
                .nodes
                .insert(new_root, self.render(&[promoted], &[root, sibling]));
            branches.push((sibling, 1, right_keys, right_children));
        }
        branches.push((root, 0, keys, children));
        for (parent, index, items, edges) in branches {
            let mut node = self.render(&items, &edges);
            if let Some(id) = write.new_root {
                self.link(&mut node, id, index);
            }
            write.nodes.insert(parent, node);
            for (i, child) in edges.into_iter().enumerate() {
                let v = write
                    .nodes
                    .entry(child)
                    .or_insert_with(|| view[&child].to_vec());
                self.link(v, parent, i);
            }
        }
        Ok(Some(write))
    }
}
