#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{BTreeSet, VecDeque};
type Key = [u8; 20];

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Retired {
    round: u64,
    owner: Key,
}

#[unsafe(no_mangle)]
pub fn candidates(
    jailed: &BTreeSet<Key>,
    active: &BTreeSet<Key>,
    retired: &Retirements<'_>,
) -> Vec<Key> {
    Keys(jailed.iter())
        .copied()
        .filter(|k| !active.contains(k) && !retired.contains(k))
        .collect()
}
pub struct Keys<'a>(std::collections::btree_set::Iter<'a, Key>);
impl<'a> Iterator for Keys<'a> {
    type Item = &'a Key;
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

#[repr(C)]
pub struct Node<'a> {
    parent: usize,
    values: [Retired; 11],
    keys: [Key; 11],
    parent_index: u16,
    count: u16,
    children: [Option<&'a Node<'a>>; 12],
}
type Slot<'a> = (&'a Node<'a>, usize, usize);
#[inline(never)]
pub fn find<'a>(mut node: &'a Node<'a>, mut depth: usize, k: &Key) -> Result<Slot<'a>, Slot<'a>> {
    loop {
        let mut pos: usize = 0;
        for key in &node.keys[..usize::from(node.count)] {
            match k.cmp(key) {
                std::cmp::Ordering::Less => break,
                std::cmp::Ordering::Equal => return Ok((node, depth, pos)),
                _ => pos += 1,
            }
        }
        if depth == 0 {
            return Err((node, depth, pos));
        }
        let child = node.children[pos].expect("missing child");
        node = child;
        depth -= 1;
    }
}
#[repr(C)]
pub struct Tree<'a> {
    node: Option<&'a Node<'a>>,
    height: usize,
    length: usize,
}
pub enum Retirements<'a> {
    Ring(VecDeque<(Key, Retired)>),
    Tree(Tree<'a>),
}
impl Retirements<'_> {
    #[inline]
    pub fn contains(&self, k: &Key) -> bool {
        match self {
            Self::Ring(r) => r.binary_search_by(|(a, _)| a.cmp(k)).is_ok(),
            Self::Tree(t) => t.node.is_some_and(|n| find(n, t.height, k).is_ok()),
        }
    }
}

#[unsafe(no_mangle)]
pub fn retired_record<'a>(
    map: &'a std::collections::BTreeMap<Key, Retired>,
    k: &Key,
) -> Option<&'a Retired> {
    map.get(k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn key(n: u8) -> Key {
        let mut k = [0; 20];
        k[19] = n;
        k
    }

    fn node<'a>(indices: &[u8]) -> Node<'a> {
        let mut n = Node {
            parent: 0,
            values: [Retired::default(); 11],
            keys: [[0; 20]; 11],
            parent_index: 0,
            count: indices.len() as u16,
            children: [None; 12],
        };
        for (slot, i) in n.keys.iter_mut().zip(indices) {
            *slot = key(*i)
        }
        n
    }

    #[test]
    fn layout_and_growth() {
        assert_eq!(offset_of!(Node<'_>, keys), 0x168);
        assert_eq!(offset_of!(Node<'_>, count), 0x246);
        assert_eq!(offset_of!(Node<'_>, children), 0x248);
        assert_eq!(size_of::<Retirements<'_>>(), 32);
        assert_eq!(size_of::<(Key, Retired)>(), 56);
        assert_eq!(size_of::<Keys<'_>>(), 72);
        let empty = BTreeSet::new();
        let tree = Retirements::Tree(Tree {
            node: None,
            height: 0,
            length: 0,
        });
        for n in [0, 1, 3, 4, 5, 8, 9, 64, 65] {
            let jailed = (0..n).rev().map(key).collect();
            let got = candidates(&jailed, &empty, &tree);
            assert_eq!(got, (0..n).map(key).collect::<Vec<_>>());
            assert_eq!(
                got.capacity(),
                if n == 0 {
                    0
                } else {
                    usize::from(n).max(4).next_power_of_two()
                }
            );
            assert_eq!(candidates(&jailed, &jailed, &tree).capacity(), 0);
        }
    }

    #[test]
    fn tree_and_wrapped_ring_agree() {
        let left = node(&[1, 2, 3, 4, 5]);
        let right = node(&[8, 9, 10, 11, 12]);
        let mut root = node(&[7]);
        root.children[0] = Some(&left);
        root.children[1] = Some(&right);
        let tree = Retirements::Tree(Tree {
            node: Some(&root),
            height: 1,
            length: 11,
        });
        let mut ring = VecDeque::with_capacity(12);
        for i in 0..10 {
            ring.push_back((key(i), Retired::default()));
        }
        ring.drain(..9);
        let mut reference = std::collections::BTreeMap::new();
        for i in [1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12] {
            ring.push_back((key(i), Retired::default()));
            reference.insert(key(i), Retired::default());
        }
        ring.pop_front();
        assert!(!ring.as_slices().1.is_empty());
        let ring = Retirements::Ring(ring);
        let mut high = key(1);
        high[0] = 1;
        let jailed = (0..20).map(key).chain([high]).collect();
        for mask in [vec![0, 1, 13], vec![6, 8, 17]] {
            let active = mask.into_iter().map(key).collect::<BTreeSet<_>>();
            let mut expected = Vec::new();
            for k in &jailed {
                assert_eq!(tree.contains(k), retired_record(&reference, k).is_some());
                if !active.contains(k) && !reference.contains_key(k) {
                    expected.push(*k)
                }
            }
            assert_eq!(candidates(&jailed, &active, &ring), expected);
            assert_eq!(candidates(&jailed, &active, &tree), expected);
        }
    }
}
