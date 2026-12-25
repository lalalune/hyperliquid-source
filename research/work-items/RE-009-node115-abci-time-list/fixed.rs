#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Sink = blake3::Hasher;
type Writer = std::io::BufWriter<Sink>;
pub enum Node {
    Children(Vec<Option<Node>>),
    Leaf(Box<Writer>, usize),
}
#[derive(Debug, PartialEq)]
#[repr(u8)]
pub enum Error {
    NotLeaf,
    NotChildren,
    Other,
    Count,
}
type Status = Result<(), Error>;
#[repr(C)]
pub struct Input([u64; 2], Vec<[u64; 12]>);
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn visit_time(t: &[u64; 2], n: &mut Node) -> Status;

    safe fn new_list(v: &Vec<[u64; 12]>) -> Node;
    safe fn write_list(v: &Vec<[u64; 12]>, n: &mut Node) -> Status;
}
#[inline(never)]
fn init(v: &Vec<[u64; 12]>) -> Node {
    new_list(v)
}
#[inline(never)]
fn visit(v: &Vec<[u64; 12]>, n: &mut Node) -> Status {
    write_list(v, n)
}
#[inline(never)]
pub fn buffer(cap: usize, s: Sink) -> Writer {
    Writer::with_capacity(cap, s)
}
#[inline(always)]
fn leaf() -> Node {
    Node::Leaf(Box::write(Box::new_uninit(), buffer(32768, Sink::new())), 1)
}
fn slots<const N: usize>(o: &mut Node) -> Result<&mut [Option<Node>; N], Error> {
    let Node::Children(v) = o else {
        return Err(Error::NotChildren);
    };
    v.as_mut_slice().try_into().map_err(|_| Error::Count)
}
#[unsafe(no_mangle)]
pub fn pair(x: &Input, out: &mut Node) -> Status {
    let [a, b] = slots(out)?;
    visit_time(&x.0, ensure(a, leaf))?;
    let inner = ensure(b, || Node::Children((0..1).map(|_| None).collect()));
    unary(&x.1, inner)
}
#[inline]
fn unary(list: &Vec<[u64; 12]>, out: &mut Node) -> Status {
    let [v] = slots(out)?;
    visit(list, v.get_or_insert_with(|| init(list)))
}
#[cfg(not(test))]
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Option<Node>> as *const ());
    std::hint::black_box(buffer as *const ());
    std::hint::black_box(pair as *const ());
}

#[inline(always)]
fn ensure(slot: &mut Option<Node>, make: impl FnOnce() -> Node) -> &mut Node {
    // The old value is known to be None. No live allocation is forgotten.
    if slot.is_none() {
        std::mem::forget(slot.replace(make()));
    }
    slot.as_mut().unwrap()
}

#[cfg(test)]
use checks::{new_list, visit_time, write_list};
#[cfg(test)]
mod checks {
    use super::*;
    use std::cell::RefCell;
    thread_local! {static TRACE: RefCell<Vec<u8>> = const {RefCell::new(Vec::new())};}
    fn mark(step: u8) {
        TRACE.with(|v| v.borrow_mut().push(step));
    }
    fn expect(order: &[u8]) {
        assert_eq!(TRACE.take(), order);
    }
    pub(super) fn visit_time(t: &[u64; 2], out: &mut Node) -> Status {
        mark(1);
        let Node::Leaf(w, word) = out else {
            return Err(Error::NotLeaf);
        };
        assert_eq!((*word, w.capacity()), (1, 32768));
        if t[0] == 0 { Err(Error::Other) } else { Ok(()) }
    }
    pub(super) fn new_list(_: &Vec<[u64; 12]>) -> Node {
        mark(2);
        children(2)
    }
    pub(super) fn write_list(x: &Vec<[u64; 12]>, n: &mut Node) -> Status {
        mark(3);
        slots::<2>(n)?;
        if x.is_empty() {
            Err(Error::Other)
        } else {
            Ok(())
        }
    }
    fn children(n: usize) -> Node {
        Node::Children((0..n).map(|_| None).collect())
    }
    #[test]
    fn shape() {
        assert_eq!(
            (
                size_of::<Input>(),
                align_of::<Input>(),
                std::mem::offset_of!(Input, 1)
            ),
            (40, 8, 16)
        );
        assert_eq!((size_of::<Option<Node>>(), size_of::<Writer>()), (24, 1944));
        let x = Input([1, 0], vec![]);
        for n in [0, 1, 3] {
            assert_eq!(pair(&x, &mut children(n)), Err(Error::Count));
        }
        assert_eq!(pair(&x, &mut leaf()), Err(Error::NotChildren));
        expect(&[]);
    }
    #[test]
    fn first_error_keeps_second_absent() {
        let mut out = children(2);
        assert_eq!(pair(&Input([0, 0], vec![]), &mut out), Err(Error::Other));
        assert!(matches!(
            slots::<2>(&mut out).unwrap(),
            [Some(Node::Leaf(_, 1)), None]
        ));
        expect(&[1]);
    }
    #[test]
    fn nested_shape() {
        let x = Input([1, 0], vec![]);
        for (second, error) in [
            (children(0), Error::Count),
            (children(2), Error::Count),
            (leaf(), Error::NotChildren),
        ] {
            let mut out = Node::Children(vec![None, Some(second)]);
            assert_eq!(pair(&x, &mut out), Err(error));
            expect(&[1]);
        }
    }
    #[test]
    fn reuse_after_error() {
        let mut out = children(2);
        let mut x = Input([1, 0], vec![]);
        assert_eq!(pair(&x, &mut out), Err(Error::Other));
        expect(&[1, 2, 3]);
        let ptr = |out: &mut Node| {
            let [Some(Node::Leaf(w, _)), _] = slots::<2>(out).unwrap() else {
                panic!()
            };
            &**w as *const _
        };
        let before = ptr(&mut out);
        x.1.push([0; 12]);
        assert_eq!(pair(&x, &mut out), Ok(()));
        expect(&[1, 3]);
        assert_eq!(ptr(&mut out), before);
    }
}
