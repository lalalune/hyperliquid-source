use root::{Node, Visit};
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => unsafe { malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), flags(l)) }
    }
}

#[cfg_attr(not(test), global_allocator)]
#[cfg_attr(test, allow(dead_code))]
static ALLOCATOR: Jemalloc = Jemalloc;

unsafe extern "Rust" {
    safe fn leaf(id: usize, out: &mut Node) -> u8;
    safe fn empty(id: usize) -> Node;
    safe fn sink(out: &mut Node, parts: &[&[&dyn Visit]]) -> u8;
}

#[repr(C)]
pub struct Leaf<T, const ID: usize>(T);

impl<T, const ID: usize> Visit for Leaf<T, ID> {
    fn visit(&self, out: &mut Node) -> u8 {
        leaf(ID, out)
    }
    fn children(&self) -> Node {
        empty(ID)
    }
}

struct Len(u64);

impl Visit for Len {
    fn visit(&self, out: &mut Node) -> u8 {
        leaf(self.0 as usize, out)
    }
    fn children(&self) -> Node {
        empty(2)
    }
}

#[inline(never)]
fn group<const N: usize>(out: &mut Node, parts: &[&[&dyn Visit]; N]) -> u8 {
    sink(out, parts)
}

/// Keeps the B-tree step out of line, as in the target.
#[inline(never)]
fn tree_next<'a, K, V>(i: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    i.next()
}

pub enum Map<K, V> {
    Row(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

enum Iter<'a, K, V> {
    Row(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Row(i) => i.next().map(|(k, v)| (k, v)),
            Iter::Tree(i) => tree_next(i),
        }
    }
}

impl<K, V> Map<K, V> {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Map::Row(r) => r.len(),
            Map::Tree(t) => t.len(),
        }
    }
    #[inline]
    fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Map::Row(r) => Iter::Row(r.iter()),
            Map::Tree(t) => Iter::Tree(t.iter()),
        }
    }
}

impl<K: Visit, V: Visit> Map<K, V> {
    #[inline(always)]
    fn visit(&self, out: &mut Node) -> u8 {
        let len = self.len();
        let mut keys: Vec<&dyn Visit> = Vec::with_capacity(len);
        let mut values: Vec<&dyn Visit> = Vec::with_capacity(len);
        for (k, v) in self.iter() {
            keys.push(k);
            values.push(v);
        }
        group(out, &[&keys, &values, &[&Len(len as u64)]])
    }
}

macro_rules! maps {
    ($($name:ident: $k:ty, $v:ty;)+) => {
        $(#[inline(never)]
        #[unsafe(no_mangle)]
        pub fn $name(m: &Map<$k, $v>, out: &mut Node) -> u8 {
            m.visit(out)
        })+

        #[cfg(not(test))]
        fn main() {
            std::hint::black_box([$($name as *const ()),+]);
        }
    };
}

maps! {
    map_0: Leaf<[u8; 20], 0>, Leaf<[u64; 11], 1>;
    map_1: Leaf<[u64; 2], 0>, Leaf<[u64; 1], 1>;
    map_2: Leaf<[u64; 1], 0>, Leaf<[u64; 27], 1>;
    map_3: Leaf<[u8; 20], 0>, Leaf<[u64; 9], 1>;
    map_4: Leaf<[u64; 1], 0>, Leaf<[u32; 3], 1>;
    map_5: Leaf<[u64; 1], 0>, Leaf<[u64; 9], 1>;
    map_6: Leaf<[u8; 0], 0>, Leaf<[u64; 34], 1>;
    map_7: Leaf<[u8; 20], 0>, Leaf<[u64; 1], 1>;
    map_8: Leaf<[u8; 20], 0>, Leaf<[u64; 3], 1>;
    map_9: Leaf<[u8; 20], 0>, Leaf<[u64; 4], 1>;
    map_10: Leaf<[u64; 1], 0>, Leaf<[u64; 11], 1>;
    map_11: Leaf<[u64; 1], 0>, Leaf<[u64; 13], 1>;
    map_12: Leaf<[u8; 20], 0>, Leaf<[u32; 3], 1>;
    map_13: Leaf<[u8; 20], 0>, Leaf<[u64; 10], 1>;
    map_14: Leaf<[u32; 1], 0>, Leaf<[u64; 2], 1>;
    map_15: Leaf<[u64; 1], 0>, Leaf<[u64; 1], 1>;
    map_16: Leaf<[u64; 1], 0>, Leaf<[u8; 21], 1>;
    map_17: Leaf<[u32; 1], 0>, Leaf<[u64; 8], 1>;
    map_18: Leaf<[u8; 16], 0>, Leaf<[u64; 1], 1>;
    map_19: Leaf<[u64; 3], 0>, Leaf<[u8; 20], 1>;
    map_20: Leaf<[u64; 1], 0>, Leaf<[u8; 1], 1>;
    map_21: Leaf<[u64; 1], 0>, Leaf<[u64; 20], 1>;
    map_22: Leaf<[u64; 1], 0>, Leaf<[u64; 6], 1>;
    map_23: Leaf<[u32; 1], 0>, Leaf<[u64; 1], 1>;
    map_24: Leaf<[u32; 1], 0>, Leaf<[u64; 4], 1>;
    map_25: Leaf<[u8; 20], 0>, Leaf<[u64; 2], 1>;
    map_26: Leaf<[u8; 20], 0>, Leaf<[u32; 9], 1>;
    map_27: Leaf<[u32; 3], 0>, Leaf<[u64; 3], 1>;
    map_28: Leaf<[u8; 32], 0>, Leaf<[u64; 16], 1>;
    map_29: Leaf<[u8; 20], 0>, Leaf<[u32; 7], 1>;
    map_30: Leaf<[u64; 1], 0>, Leaf<[u64; 3], 1>;
    map_31: Leaf<[u8; 20], 0>, Leaf<[u64; 23], 1>;
    map_32: Leaf<[u64; 22], 0>, Leaf<[u64; 16], 1>;
    map_33: Leaf<[u64; 2], 0>, Leaf<[u64; 7], 1>;
    map_34: Leaf<[u8; 20], 0>, Leaf<[u8; 0], 1>;
    map_35: Leaf<[u8; 32], 0>, Leaf<[u64; 9], 1>;
    map_36: Leaf<[u8; 0], 0>, Leaf<[u64; 9], 1>;
    map_37: Leaf<[u8; 32], 0>, Leaf<[u8; 0], 1>;
    map_38: Leaf<[u8; 0], 0>, Leaf<[u32; 3], 1>;
    map_39: Leaf<[u8; 0], 0>, Leaf<[u8; 0], 1>;
    map_40: Leaf<[u64; 4], 0>, Leaf<[u64; 8], 1>;
    map_41: Leaf<[u8; 0], 0>, Leaf<[u64; 8], 1>;
    map_42: Leaf<[u8; 32], 0>, Leaf<[u64; 8], 1>;
    map_43: Leaf<[u64; 1], 0>, Leaf<[u64; 5], 1>;
    map_44: Leaf<[u64; 8], 0>, Leaf<[u64; 9], 1>;
    map_45: Leaf<[u8; 0], 0>, Leaf<[u64; 5], 1>;
    map_46: Leaf<[u64; 4], 0>, Leaf<[u64; 9], 1>;
    map_47: Leaf<[u8; 20], 0>, Leaf<[u64; 5], 1>;
    map_48: Leaf<[u8; 20], 0>, Leaf<[u64; 7], 1>;
    map_49: Leaf<[u64; 1], 0>, Leaf<[u64; 22], 1>;
    map_50: Leaf<[u64; 1], 0>, Leaf<[u64; 4], 1>;
    map_51: Leaf<[u64; 2], 0>, Leaf<[u64; 5], 1>;
    map_52: Leaf<[u64; 1], 0>, Leaf<[u64; 14], 1>;
    map_53: Leaf<[u64; 1], 0>, Leaf<[u64; 8], 1>;
    map_54: Leaf<[u64; 3], 0>, Leaf<[u8; 1], 1>;
    map_55: Leaf<[u8; 20], 0>, Leaf<[u64; 6], 1>;
    map_56: Leaf<[u64; 8], 0>, Leaf<[u64; 5], 1>;
    map_57: Leaf<[u64; 4], 0>, Leaf<[u32; 3], 1>;
    map_58: Leaf<[u8; 20], 0>, Leaf<[u8; 2], 1>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[unsafe(no_mangle)]
    fn leaf(id: usize, out: &mut Node) -> u8 {
        let Node::Children(seen) = out else { return 1 };
        seen.extend((0..=id).map(|_| Node::Leaf));
        seen.push(Node::Empty);
        4
    }
    #[unsafe(no_mangle)]
    fn empty(_: usize) -> Node {
        Node::Empty
    }
    #[unsafe(no_mangle)]
    fn sink(out: &mut Node, parts: &[&[&dyn Visit]]) -> u8 {
        parts.iter().flat_map(|p| p.iter()).fold(4, |s, v| if s == 4 { v.visit(out) } else { s })
    }

    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    struct Key(u64);
    impl Visit for Key {
        fn visit(&self, out: &mut Node) -> u8 {
            leaf(self.0 as usize, out)
        }
        fn children(&self) -> Node {
            Node::Empty
        }
    }

    fn runs(map: &Map<Key, Key>) -> Vec<usize> {
        let mut out = Node::Children(Vec::new());
        assert_eq!(map.visit(&mut out), 4);
        let Node::Children(seen) = &out else { panic!() };
        let mut runs: Vec<_> = seen.split(|n| matches!(n, Node::Empty)).map(<[_]>::len).collect();
        assert_eq!(runs.pop(), Some(0));
        runs
    }

    #[test]
    fn keys_then_values_then_length() {
        // A wrapped deque keeps insertion order. A tree sorts by key.
        let mut row = VecDeque::with_capacity(3);
        row.extend([(Key(9), Key(9)), (Key(7), Key(1)), (Key(5), Key(2))]);
        row.pop_front();
        row.push_back((Key(6), Key(3)));
        assert!(!row.as_slices().1.is_empty());
        assert_eq!(runs(&Map::Row(row)), [8, 6, 7, 2, 3, 4, 4]);
        let tree = BTreeMap::from([(Key(7), Key(1)), (Key(5), Key(2)), (Key(6), Key(3))]);
        assert_eq!(runs(&Map::Tree(tree)), [6, 7, 8, 3, 4, 2, 4]);
        assert_eq!(runs(&Map::Row(VecDeque::new())), [1]);
        assert_eq!(runs(&Map::Tree(BTreeMap::new())), [1]);
    }
}
