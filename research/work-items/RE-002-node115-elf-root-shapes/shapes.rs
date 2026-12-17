use root::{Error, Node, Status, Visit};
use std::alloc::{GlobalAlloc, Layout};
use std::num::{NonZeroU32, NonZeroU64};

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

/// The helper of RE-002-node115-elf-root-groups. rustc inlines it here for one
/// child, and for two children if the payload is small.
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
    safe fn visit_far(item: *const (), out: &mut Node) -> Status;
    safe fn children_far(item: *const ()) -> Node;
    safe fn visit_near(item: *const (), id: usize, out: &mut Node) -> Status;
    safe fn children_near(item: *const (), id: usize) -> Node;
}

/// A leaf of an upstream crate, reached through the GOT.
#[repr(transparent)]
pub struct Far<T>(T);

impl<T> Visit for Far<T> {
    fn visit(&self, out: &mut Node) -> Status {
        visit_far(&raw const *self as *const (), out)
    }
    fn children(&self) -> Node {
        children_far(&raw const *self as *const ())
    }
}

/// A leaf of the same crate, called directly.
#[repr(transparent)]
pub struct Near<T, const ID: usize>(T);

impl<T, const ID: usize> Visit for Near<T, ID> {
    #[inline(never)]
    fn visit(&self, out: &mut Node) -> Status {
        visit_near(&raw const *self as *const (), ID, out)
    }
    #[inline(never)]
    fn children(&self) -> Node {
        children_near(&raw const *self as *const (), ID)
    }
}

// Leaf encodings. Each gives `Option` another place or value for `None`.
#[repr(C)]
pub struct Head<A, B>(A, B);
#[allow(dead_code)]
pub enum Two {
    A(u64),
    B(u64),
}
#[allow(dead_code)]
pub enum Three {
    A,
    B,
    C,
}
#[allow(dead_code)]
pub enum Five {
    A,
    B,
    C,
    D,
    E,
}
/// A vector variant and `UNITS` others in the capacity niche.
#[allow(dead_code)]
pub enum TaggedOne<const K: usize> {
    Full(Head<Vec<u8>, [u64; K]>),
    A,
}
#[allow(dead_code, clippy::upper_case_acronyms)]
pub enum TaggedTwenty<const K: usize> {
    Full(Head<Vec<u8>, [u64; K]>),
    A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T,
}

pub trait Root {
    fn root(&self, out: &mut Node) -> Status;
}

impl<T: Visit> Root for Option<T> {
    #[inline(always)]
    fn root(&self, out: &mut Node) -> Status {
        match self {
            Some(item) => group(out, [&[item], &[&1u64]]),
            None => group(out, [&[], &[&0u64]]),
        }
    }
}

impl<T: Visit, const N: usize> Root for [T; N] {
    #[inline(always)]
    fn root(&self, out: &mut Node) -> Status {
        let all = self.each_ref().map(|item| item as &dyn Visit);
        group(out, [&all, &[&(self.len() as u64)]])
    }
}

/// A struct with one visited field.
#[repr(transparent)]
pub struct One<T>(T);

impl<T: Visit> Root for One<T> {
    #[inline(always)]
    fn root(&self, out: &mut Node) -> Status {
        group(out, [&[&self.0]])
    }
}

/// Two fields, visited in memory order.
#[repr(C)]
pub struct Pair<A, B>(A, B);

impl<A: Visit, B: Visit> Root for Pair<A, B> {
    #[inline(always)]
    fn root(&self, out: &mut Node) -> Status {
        group(out, [&[&self.0], &[&self.1]])
    }
}

/// Two fields, the one at the higher offset first.
#[repr(C)]
pub struct Swap<A, B>(A, B);

impl<A: Visit, B: Visit> Root for Swap<A, B> {
    #[inline(always)]
    fn root(&self, out: &mut Node) -> Status {
        group(out, [&[&self.1], &[&self.0]])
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
        static $size: [usize; 2] = [size_of::<$t>(), align_of::<$t>()];)+

        #[cfg(not(test))]
        fn main() {
            std::hint::black_box([$($name as *const ()),+]);
        }
    };
}

#[cfg(not(small_payload))]
roots! {
    root_0, size_0: Option<Far<Head<bool, [u8; 0]>>>;
    root_1, size_1: Option<Far<Three>>;
    root_2, size_2: Option<Far<Five>>;
    root_3, size_3: Option<Far<Head<bool, [u8; 1]>>>;
    root_4, size_4: Option<Far<[u8; 4]>>;
    root_5, size_5: Option<Far<[u32; 1]>>;
    root_6, size_6: Option<Far<Head<NonZeroU32, [u32; 0]>>>;
    root_7, size_7: Option<Far<[u64; 1]>>;
    root_8, size_8: Option<Far<Head<NonZeroU64, [u64; 0]>>>;
    root_9, size_9: Option<Far<Head<NonZeroU32, [u32; 2]>>>;
    root_10, size_10: Option<Far<[u8; 16]>>;
    root_11, size_11: Option<Far<Head<NonZeroU64, [u64; 1]>>>;
    root_12, size_12: Option<Far<Head<[u64; 1], bool>>>;
    root_13, size_13: Option<Far<[u8; 20]>>;
    root_14, size_14: Option<Far<[u8; 21]>>;
    root_15, size_15: Option<Far<[u64; 3]>>;
    root_16, size_16: Option<Far<Head<Vec<u8>, [u64; 0]>>>;
    root_17, size_17: Option<Far<Head<Vec<u8>, [u64; 1]>>>;
    root_18, size_18: Option<Far<TaggedOne<1>>>;
    root_19, size_19: Option<Far<Head<Vec<u8>, [u64; 4]>>>;
    root_20, size_20: Option<Far<TaggedOne<4>>>;
    root_21, size_21: Option<Far<TaggedOne<5>>>;
    root_22, size_22: Option<Far<Head<[u64; 8], NonZeroU32>>>;
    root_23, size_23: Option<Far<Head<NonZeroU64, [u64; 10]>>>;
    root_24, size_24: Option<Far<Head<Vec<u8>, [u64; 9]>>>;
    root_25, size_25: Option<Far<Head<Vec<u8>, [u64; 11]>>>;
    root_26, size_26: Option<Far<[u64; 15]>>;
    root_27, size_27: Option<Far<TaggedTwenty<19>>>;
    root_28, size_28: Option<Far<Head<Two, [u64; 109]>>>;
    root_29, size_29: [Far<[u64; 1]>; 2];
    root_30, size_30: [Far<[u64; 2]>; 2];
    root_31, size_31: [Far<[u64; 3]>; 2];
    root_32, size_32: [Far<[u64; 4]>; 2];
    root_33, size_33: One<Near<[u8; 1], 0>>;
    root_34, size_34: One<Far<[u8; 1]>>;
    root_35, size_35: One<Far<[u32; 3]>>;
    root_36, size_36: One<Near<[u64; 2], 0>>;
    root_37, size_37: One<Near<[u8; 21], 0>>;
    root_38, size_38: One<Near<[u64; 3], 0>>;
    root_39, size_39: One<Near<[u64; 4], 0>>;
    root_40, size_40: One<Near<[u64; 8], 0>>;
    root_41, size_41: One<Near<[u64; 9], 0>>;
    root_42, size_42: One<Far<[u64; 12]>>;
    root_43, size_43: Pair<Far<[u8; 1]>, Far<[u8; 1]>>;
}

#[cfg(small_payload)]
roots! {
    root_0, size_0: Option<Far<Five>>;
    root_1, size_1: Option<Far<[u32; 1]>>;
    root_2, size_2: Option<Far<[u64; 1]>>;
    root_3, size_3: Option<Near<[u64; 1], 0>>;
    root_4, size_4: Option<Near<Head<NonZeroU64, [u64; 0]>, 0>>;
    root_5, size_5: Option<Far<Head<NonZeroU32, [u32; 2]>>>;
    root_6, size_6: Option<Far<[u8; 16]>>;
    root_7, size_7: Option<Far<[u8; 20]>>;
    root_8, size_8: Option<Far<Head<Vec<u8>, [u64; 4]>>>;
    root_9, size_9: Option<Far<Head<Two, [u64; 6]>>>;
    root_10, size_10: Pair<Near<[u64; 4], 0>, Near<[u64; 4], 1>>;
    root_11, size_11: Pair<Far<[u8; 1]>, Near<[u8; 33], 0>>;
    root_12, size_12: Swap<Near<[u64; 1], 0>, Far<[u64; 1]>>;
    root_13, size_13: Pair<Far<[u64; 1]>, Near<[u64; 0], 0>>;
    root_14, size_14: Pair<Near<[u64; 1], 0>, u64>;
    root_15, size_15: Pair<Far<[u64; 1]>, u64>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local!(static LOG: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) });

    #[unsafe(no_mangle)]
    fn visit_far(_: *const (), _: &mut Node) -> Status {
        unreachable!()
    }
    #[unsafe(no_mangle)]
    fn children_far(_: *const ()) -> Node {
        unreachable!()
    }
    #[unsafe(no_mangle)]
    fn visit_near(_: *const (), _: usize, _: &mut Node) -> Status {
        unreachable!()
    }
    #[unsafe(no_mangle)]
    fn children_near(_: *const (), _: usize) -> Node {
        unreachable!()
    }
    #[unsafe(no_mangle)]
    fn seen(item: u64) {
        LOG.with_borrow_mut(|log| log.push(item));
    }
    #[unsafe(no_mangle)]
    fn make_leaf() -> Node {
        Node::Children(Vec::new())
    }

    struct Item(u64);
    impl Visit for Item {
        fn visit(&self, _: &mut Node) -> Status {
            seen(self.0);
            if self.0 == 13 { Err(Error::Unseen2) } else { Ok(()) }
        }
        fn children(&self) -> Node {
            make_leaf()
        }
    }

    fn run(root: &dyn Root, slots: usize) -> (Status, Vec<u64>, Vec<bool>) {
        let mut out = Node::Children((0..slots).map(|_| None).collect());
        let status = root.root(&mut out);
        let Node::Children(slots) = out else { panic!() };
        (status, LOG.take(), slots.iter().map(Option::is_some).collect())
    }

    #[test]
    fn options_add_a_presence_word() {
        assert_eq!(run(&Some(Item(7)), 2), (Ok(()), vec![7, 1], vec![true, true]));
        assert_eq!(run(&None::<Item>, 2), (Ok(()), vec![0], vec![false, true]));
        assert_eq!(run(&Some(Item(13)), 2), (Err(Error::Unseen2), vec![13], vec![true, false]));
    }

    #[test]
    fn arrays_add_their_length() {
        assert_eq!(run(&[Item(7), Item(5)], 2), (Ok(()), vec![7, 5, 2], vec![true, true]));
    }

    #[test]
    fn fields_have_one_child_each() {
        assert_eq!(run(&One(Item(7)), 1), (Ok(()), vec![7], vec![true]));
        assert_eq!(run(&Pair(Item(7), Item(5)), 2), (Ok(()), vec![7, 5], vec![true, true]));
        assert_eq!(run(&Swap(Item(7), Item(5)), 2), (Ok(()), vec![5, 7], vec![true, true]));
        assert_eq!(run(&One(Item(7)), 2).0, Err(Error::ChildCount));
    }
}
