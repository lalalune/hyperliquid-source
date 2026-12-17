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

/// The payload only decides whether rustc inlines the drop of an empty slot.
#[cfg(not(small_payload))]
pub struct Payload {
    _words: [u64; 200],
    _nodes: Vec<[u64; 4]>,
}
#[cfg(small_payload)]
pub struct Payload(#[allow(dead_code)] u64);

pub enum Node {
    Children(Vec<Option<Node>>),
    Leaf(Box<Payload>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Error {
    Unseen0,
    NotChildren,
    Unseen2,
    ChildCount,
}

pub trait Visit {
    fn visit(&self, out: &mut Node) -> Result<(), Error>;
    fn children(&self) -> Node;
}

#[inline(never)]
pub fn group<const N: usize>(out: &mut Node, parts: [&[&dyn Visit]; N]) -> Result<(), Error> {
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

#[cfg(not(test))]
fn main() {
    std::hint::black_box([
        group::<1> as *const (),
        group::<2> as *const (),
        group::<3> as *const (),
        group::<4> as *const (),
        group::<5> as *const (),
        group::<6> as *const (),
        group::<7> as *const (),
        group::<8> as *const (),
        group::<9> as *const (),
        group::<10> as *const (),
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Item<'a>(u8, Result<(), Error>, &'a RefCell<Vec<(u8, bool)>>);

    impl Visit for Item<'_> {
        fn visit(&self, out: &mut Node) -> Result<(), Error> {
            let Node::Children(c) = out else { panic!() };
            self.2.borrow_mut().push((self.0, c.is_empty()));
            c.push(None);
            self.1
        }
        fn children(&self) -> Node {
            Node::Children(Vec::new())
        }
    }

    #[test]
    fn fills_slots_once_and_stops_at_the_first_error() {
        let log = RefCell::new(Vec::new());
        let [a, b, c] = [1, 2, 3].map(|n| Item(n, Ok(()), &log));
        let bad = Item(4, Err(Error::Unseen2), &log);
        let mut out = Node::Children(vec![None, None, None]);
        assert_eq!(group(&mut out, [&[&a, &b], &[], &[&c]]), Ok(()));
        assert_eq!(log.take(), [(1, true), (2, false), (3, true)]);
        let Node::Children(slots) = &out else { panic!() };
        assert!(slots[0].is_some() && slots[1].is_none() && slots[2].is_some());
        // The second item of a failed list and all later lists are skipped.
        assert_eq!(group(&mut out, [&[&bad, &a], &[&b], &[&c]]), Err(Error::Unseen2));
        assert_eq!(log.take(), [(4, false)]);
    }

    #[test]
    fn rejects_leaves_and_other_child_counts() {
        let log = RefCell::new(Vec::new());
        let a = Item(1, Ok(()), &log);
        let mut out = Node::Children(vec![None]);
        assert_eq!(group(&mut out, [&[&a], &[&a]]), Err(Error::ChildCount));
        #[cfg(small_payload)]
        let payload = Payload(0);
        #[cfg(not(small_payload))]
        let payload = Payload { _words: [0; 200], _nodes: Vec::new() };
        assert_eq!(group(&mut Node::Leaf(Box::new(payload)), [&[&a]]), Err(Error::NotChildren));
        assert!(log.take().is_empty());
    }
}
