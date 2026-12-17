use root::{Error, Node, Status, Visit};
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeSet, VecDeque};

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

/// The helper of RE-002-node115-elf-root-groups. The target keeps it out of line
/// for the large payload and inlines it for small ones.
#[cfg_attr(not(small_payload), inline(never))]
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

macro_rules! sequences {
    ($($name:ident)+) => {$(
        impl<T: Visit> Root for $name<T> {
            #[inline(always)]
            fn root(&self, out: &mut Node) -> Status {
                let len = self.len();
                let mut all: Vec<&dyn Visit> = Vec::with_capacity(len);
                for item in self.iter().map(|item| item as &dyn Visit) {
                    all.push(item);
                }
                group(out, [&all, &[&(len as u64)]])
            }
        }
    )+};
}

sequences! { BTreeSet VecDeque }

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
            // Any second vector type keeps one capacity check from being folded.
            std::hint::black_box(Vec::<u8>::with_capacity(std::env::args().count()));
        }
    };
}

roots! {
    root_0, size_0: BTreeSet<Leaf<[u8; 4], 0>>;
    root_1, size_1: BTreeSet<Leaf<[u32; 1], 0>>;
    root_2, size_2: BTreeSet<Leaf<[u64; 1], 0>>;
    root_3, size_3: BTreeSet<Leaf<[u64; 2], 0>>;
    root_4, size_4: BTreeSet<Leaf<[u8; 20], 0>>;
    root_5, size_5: BTreeSet<Leaf<[u8; 32], 0>>;
    root_6, size_6: BTreeSet<Leaf<[u32; 8], 0>>;
    root_7, size_7: BTreeSet<Leaf<[u64; 6], 0>>;
    root_8, size_8: BTreeSet<Leaf<[u64; 19], 0>>;
    root_9, size_9: VecDeque<Leaf<[u64; 1], 0>>;
    root_10, size_10: VecDeque<Leaf<[u64; 4], 0>>;
    root_11, size_11: VecDeque<Leaf<[u64; 5], 0>>;
    root_12, size_12: VecDeque<Leaf<[u64; 10], 0>>;
    root_13, size_13: VecDeque<Leaf<[u64; 24], 0>>;
}

#[cfg(all(test, not(small_payload)))]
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

    impl PartialEq for Item {
        fn eq(&self, other: &Self) -> bool {
            self.0 == other.0
        }
    }
    impl Eq for Item {}
    impl PartialOrd for Item {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for Item {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            self.0.cmp(&other.0)
        }
    }

    #[test]
    fn sets_visit_in_key_order() {
        // 100 items give a tree of more than one level.
        let set: BTreeSet<_> = (0..100).map(|n| Item(n * 37 % 100)).collect();
        assert_eq!(run(&set, 2), [(0..100).collect(), vec![100]]);
        assert_eq!(run(&BTreeSet::<Item>::new(), 2), [vec![], vec![0]]);
    }

    #[test]
    fn deques_visit_in_queue_order() {
        let mut queue = VecDeque::with_capacity(3);
        queue.extend([Item(9), Item(7), Item(5)]);
        queue.pop_front();
        queue.push_back(Item(6));
        assert!(!queue.as_slices().1.is_empty());
        assert_eq!(run(&queue, 2), [vec![7, 5, 6], vec![3]]);
    }
}
