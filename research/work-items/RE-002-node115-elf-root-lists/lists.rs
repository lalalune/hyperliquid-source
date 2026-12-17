use root::{Error, Node, Status, Visit};
use std::alloc::{GlobalAlloc, Layout};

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

/// The helper of RE-002-node115-elf-root-groups. Small payloads let rustc inline
/// the two-child form into its callers.
pub fn group<const N: usize>(out: &mut Node, parts: [&[&dyn Visit]; N]) -> Status {
    let Node::Children(slots) = out else { return Err(Error::NotChildren) };
    let slots: &mut [Option<Node>; N] =
        slots.as_mut_slice().try_into().map_err(|_| Error::ChildCount)?;
    for (part, slot) in parts.into_iter().zip(slots) {
        for item in part {
            item.visit(slot.get_or_insert_with(|| item.children()))?;
        }
    }
    Ok(())
}

unsafe extern "Rust" {
    safe fn leaf(id: usize, out: &mut Node) -> Status;
    safe fn empty(id: usize) -> Node;
}

#[repr(C)]
pub struct Leaf<T, const ID: usize>(T);

impl<T, const ID: usize> Visit for Leaf<T, ID> {
    fn visit(&self, out: &mut Node) -> Status {
        leaf(ID, out)
    }
    fn children(&self) -> Node {
        empty(ID)
    }
}

pub trait Root {
    fn root(&self, out: &mut Node) -> Status;
}

impl<T: Visit> Root for Vec<T> {
    #[inline(always)]
    fn root(&self, out: &mut Node) -> Status {
        let len = self.len();
        let mut all: Vec<&dyn Visit> = Vec::with_capacity(len);
        for item in self {
            all.push(item);
        }
        group(out, [&all, &[&(len as u64)]])
    }
}

pub trait Bucket {
    type Key: Visit;
    type Value: Visit;
    fn key(&self) -> &Self::Key;
    fn value(&self) -> &Self::Value;
}

/// Bucket field orders, named by position: H hash, K key, V value.
macro_rules! buckets {
    ($($name:ident { $($field:ident: $t:ty),+ })+) => {$(
        #[repr(C)]
        pub struct $name<K, V> { $($field: $t),+ }
        impl<K: Visit, V: Visit> Bucket for $name<K, V> {
            type Key = K;
            type Value = V;
            fn key(&self) -> &K {
                &self.key
            }
            fn value(&self) -> &V {
                &self.value
            }
        }
    )+};
}

buckets! {
    HKV { hash: u64, key: K, value: V }
    HVK { hash: u64, value: V, key: K }
    KHV { key: K, hash: u64, value: V }
    VHK { value: V, hash: u64, key: K }
}

/// Insertion-ordered hash map: dense entries, a raw table, then hasher state.
pub struct Index<B, const STATE: usize> {
    entries: Vec<B>,
    _table: [u64; 3],
    len: usize,
    _state: [u64; STATE],
}

impl<B: Bucket, const STATE: usize> Root for Index<B, STATE> {
    #[inline(always)]
    fn root(&self, out: &mut Node) -> Status {
        let len = self.len;
        let mut keys: Vec<&dyn Visit> = Vec::with_capacity(len);
        let mut values: Vec<&dyn Visit> = Vec::with_capacity(len);
        for bucket in &self.entries {
            keys.push(bucket.key());
            values.push(bucket.value());
        }
        group(out, [&keys, &values, &[&(len as u64)]])
    }
}

macro_rules! roots {
    ($($name:ident, $size:ident: $t:ty;)+) => {
        $(#[inline(never)]
        #[unsafe(no_mangle)]
        pub fn $name(x: &$t, out: &mut Node) -> Status {
            x.root(out)
        }
        #[used]
        #[unsafe(no_mangle)]
        static $size: usize = size_of::<$t>();)+

        #[cfg(not(test))]
        fn main() {
            std::hint::black_box([$($name as *const ()),+]);
        }
    };
}

#[cfg(not(small_payload))]
roots! {
    root_0, size_0: Vec<Leaf<[u64; 1], 0>>;
    root_1, size_1: Vec<Leaf<[u64; 2], 0>>;
    root_2, size_2: Vec<Leaf<[u64; 3], 0>>;
    root_3, size_3: Vec<Leaf<[u64; 4], 0>>;
    root_4, size_4: Vec<Leaf<[u64; 5], 0>>;
    root_5, size_5: Vec<Leaf<[u64; 6], 0>>;
    root_6, size_6: Vec<Leaf<[u64; 7], 0>>;
    root_7, size_7: Vec<Leaf<[u64; 8], 0>>;
    root_8, size_8: Vec<Leaf<[u64; 12], 0>>;
    root_9, size_9: Vec<Leaf<[u64; 34], 0>>;
    root_10, size_10: Vec<Leaf<[u64; 41], 0>>;
    root_11, size_11: Vec<Leaf<[u128; 22], 0>>;
    root_12, size_12: Index<HKV<Leaf<[u64; 1], 0>, Leaf<[u64; 1], 1>>, 0>;
    root_13, size_13: Index<VHK<Leaf<[u64; 1], 0>, Leaf<[u8; 16], 1>>, 0>;
    root_14, size_14: Index<HKV<Leaf<[u64; 1], 0>, Leaf<[u64; 1], 1>>, 2>;
    root_15, size_15: Index<HKV<Leaf<[u8; 20], 0>, Leaf<[u8; 20], 1>>, 2>;
    root_16, size_16: Index<HVK<Leaf<[u8; 20], 0>, Leaf<[u64; 3], 1>>, 2>;
    root_17, size_17: Index<HVK<Leaf<[u8; 20], 0>, Leaf<[u64; 8], 1>>, 2>;
    root_18, size_18: Index<KHV<Leaf<[u8; 16], 0>, Leaf<[u64; 1], 1>>, 2>;
    root_19, size_19: Index<VHK<Leaf<[u64; 1], 0>, Leaf<[u64; 4], 1>>, 2>;
    root_20, size_20: Index<VHK<Leaf<[u64; 1], 0>, Leaf<[u64; 7], 1>>, 2>;
    root_21, size_21: Index<VHK<Leaf<[u64; 1], 0>, Leaf<[u64; 10], 1>>, 2>;
    root_22, size_22: Index<VHK<Leaf<[u64; 1], 0>, Leaf<[u64; 13], 1>>, 2>;
    root_23, size_23: Index<VHK<Leaf<[u64; 1], 0>, Leaf<[u64; 18], 1>>, 2>;
    root_24, size_24: Index<VHK<Leaf<[u64; 1], 0>, Leaf<[u64; 22], 1>>, 2>;
    root_25, size_25: Index<VHK<Leaf<[u8; 20], 0>, Leaf<[u64; 3], 1>>, 2>;
    root_26, size_26: Index<VHK<Leaf<[u8; 20], 0>, Leaf<[u32; 8], 1>>, 2>;
    root_27, size_27: Index<VHK<Leaf<[u8; 20], 0>, Leaf<[u64; 4], 1>>, 2>;
    root_28, size_28: Index<VHK<Leaf<[u8; 20], 0>, Leaf<[u64; 10], 1>>, 2>;
    root_29, size_29: Index<VHK<Leaf<[u8; 20], 0>, Leaf<[u64; 15], 1>>, 2>;
    root_30, size_30: Index<VHK<Leaf<[u8; 20], 0>, Leaf<[u64; 25], 1>>, 2>;
    root_31, size_31: Index<VHK<Leaf<[u8; 20], 0>, Leaf<[u64; 28], 1>>, 2>;
}

#[cfg(small_payload)]
roots! {
    root_0, size_0: Vec<Leaf<[u64; 5], 0>>;
    root_1, size_1: Vec<Leaf<[u64; 7], 0>>;
    root_2, size_2: Vec<Leaf<[u64; 13], 0>>;
    root_3, size_3: Vec<Leaf<[u64; 24], 0>>;
    root_4, size_4: Vec<Leaf<[u64; 34], 0>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[unsafe(no_mangle)]
    fn leaf(_: usize, _: &mut Node) -> Status {
        unreachable!()
    }
    #[unsafe(no_mangle)]
    fn empty(_: usize) -> Node {
        unreachable!()
    }

    struct Item(u64);
    impl Visit for Item {
        fn visit(&self, out: &mut Node) -> Status {
            self.0.visit(out)
        }
        fn children(&self) -> Node {
            self.0.children()
        }
    }

    fn run(root: &dyn Root, slots: usize) -> Vec<Vec<u64>> {
        let mut out = Node::Children((0..slots).map(|_| None).collect());
        assert_eq!(root.root(&mut out), Ok(()));
        let Node::Children(slots) = out else { panic!() };
        let parts = |slot: Option<Node>| match slot {
            None => Vec::new(),
            Some(Node::Leaf(p)) => p.parts.iter().map(|x| x[0]).collect(),
            Some(Node::Children(_)) => panic!(),
        };
        slots.into_iter().map(parts).collect()
    }

    #[test]
    fn items_then_length() {
        assert_eq!(run(&vec![Item(9), Item(7), Item(8)], 2), [vec![9, 7, 8], vec![3]]);
        assert_eq!(run(&Vec::<Item>::new(), 2), [vec![], vec![0]]);
    }

    #[test]
    fn keys_then_values_then_table_length() {
        let entries = [(5, 50), (3, 30)]
            .map(|(k, v)| VHK { value: Item(v), hash: 1, key: Item(k) })
            .into();
        let index = Index { entries, _table: [0; 3], len: 2, _state: [0; 2] };
        assert_eq!(run(&index, 3), [vec![5, 3], vec![50, 30], vec![2]]);
    }
}
