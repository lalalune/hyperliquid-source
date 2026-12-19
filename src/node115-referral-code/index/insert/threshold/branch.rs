//! Stage a tree write before committing either index.
use super::*;
use alloc::collections::BTreeSet;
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

    pub(super) fn unpack(&self, node: &[u8]) -> Result<Vec<Vec<u8>>, SnapshotError> {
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

    // Snapshot validation, including siblings outside the insertion path.
    pub(super) fn validate_tree(
        &self,
        header: &[u8],
        view: &Allocations<'_>,
    ) -> Result<BTreeSet<u64>, SnapshotError> {
        let mut seen = BTreeSet::new();
        let mut pending = vec![(word(header, 8)?, word(header, 16)?, 0, 0u16)];
        let mut count = 0;
        while let Some((id, level, parent, index)) = pending.pop() {
            if id == 0 || !seen.insert(id) {
                return Err(InvalidLayout);
            }
            let size = self.leaf + if level == 0 { 0 } else { 96 };
            let node = view
                .get(&id)
                .ok_or(MissingAllocation)?
                .get(..size)
                .ok_or(Truncated)?;
            let n = u16::from_le_bytes(node[self.leaf - 2..self.leaf].try_into().unwrap());
            if !(1..=11).contains(&n)
                || word(node, self.parent)? != parent
                || (parent != 0
                    && (n < 5 || node[self.leaf - 4..self.leaf - 2] != index.to_le_bytes()))
            {
                return Err(InvalidLayout);
            }
            count += u64::from(n);
            if level > 0 {
                for i in 0..=n {
                    pending.push((
                        word(node, self.leaf + usize::from(i) * 8)?,
                        level - 1,
                        id,
                        i,
                    ));
                }
            }
        }
        if count != word(header, 24)? {
            return Err(InvalidLayout);
        }
        Ok(seen)
    }

    fn stage_node(
        &self,
        write: &mut Write,
        view: &Allocations<'_>,
        id: u64,
        items: &[Vec<u8>],
        edges: &[u64],
    ) {
        let node = self.render(items, edges);
        write.nodes.insert(id, node);
        for (i, &child) in edges.iter().enumerate() {
            let v = write
                .nodes
                .entry(child)
                .or_insert_with(|| view[&child].to_vec());
            self.link(v, id, i);
        }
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
        let height = word(header, 16)?;
        if height == 0 || height >= 64 {
            return Ok(None);
        }
        self.validate_tree(header, view)?;
        let root = word(header, 8)?;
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
        let mut path = Vec::new();
        let mut id = root;
        for level in (0..=height).rev() {
            let node = view[&id];
            let keys = self.unpack(node)?;
            let pos = position(&keys)?;
            let mut edges = Vec::new();
            if level > 0 {
                for i in 0..=keys.len() {
                    edges.push(word(node, self.leaf + 8 * i)?);
                }
            }
            path.push((id, pos, keys, edges));
            if level > 0 {
                id = word(node, self.leaf + 8 * pos)?;
            }
        }

        let mut write = Write {
            nodes: BTreeMap::new(),
            extra: Vec::new(),
            new_root: None,
        };
        let mut storage =
            core::iter::once(extra).chain(reserve.into_iter().map(|id| (id != 0).then_some(id)));
        let mut incoming = row.to_vec();
        let mut right = None;
        while let Some((id, pos, mut keys, mut edges)) = path.pop() {
            keys.insert(pos, incoming);
            if let Some(child) = right {
                edges.insert(pos + 1, child);
            }
            if keys.len() <= 11 {
                self.stage_node(&mut write, view, id, &keys, &edges);
                if let Some((parent, index, ..)) = path.last() {
                    self.link(write.nodes.get_mut(&id).unwrap(), *parent, *index);
                }
                return Ok(Some(write));
            }
            let Some(sibling) = storage.next().flatten() else {
                return Ok(None);
            };
            write.extra.push(sibling);
            validate(&write.extra, view)?;
            let cut = separator(pos) + 1;
            let tail = keys.split_off(cut);
            incoming = keys.pop().unwrap();
            let moved = if edges.is_empty() {
                Vec::new()
            } else {
                edges.split_off(cut)
            };
            self.stage_node(&mut write, view, id, &keys, &edges);
            self.stage_node(&mut write, view, sibling, &tail, &moved);
            right = Some(sibling);
        }
        let Some(new_root) = storage.next().flatten() else {
            return Ok(None);
        };
        write.extra.push(new_root);
        validate(&write.extra, view)?;
        write.new_root = Some(new_root);
        self.stage_node(
            &mut write,
            view,
            new_root,
            &[incoming],
            &[root, right.unwrap()],
        );
        Ok(Some(write))
    }
}
