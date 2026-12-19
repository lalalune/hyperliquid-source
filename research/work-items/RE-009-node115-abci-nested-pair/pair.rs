#[allow(dead_code)]
#[path = "groups.rs"]
mod model;
use model::{Error, Node, Visit, group};
type Code = Result<(), Error>;

#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn apply(id: usize, field: *const (), out: &mut Node) -> Code;
    safe fn init(id: usize, field: *const ()) -> Node;
}
#[repr(transparent)]
struct Field<T, const ID: usize>(T);
impl<T, const ID: usize> Visit for Field<T, ID> {
    fn visit(&self, out: &mut Node) -> Code {
        apply(ID, (&raw const *self).cast(), out)
    }
    fn children(&self) -> Node {
        init(ID, (&raw const *self).cast())
    }
}

// Opaque fields with the observed size, alignment and nontrivial drop.
#[repr(C)]
struct Owned(Vec<u64>, [u64; 4]);

mod inner {
    use super::*;
    #[repr(C)]
    pub(super) struct Base(
        pub(super) Field<[u64; 2], 8>,
        pub(super) Field<Owned, 9>,
        pub(super) Field<[u64; 2], 10>,
        pub(super) Field<Owned, 11>,
        pub(super) Field<u64, 6>,
        pub(super) Field<u64, 12>,
        pub(super) Field<u8, 5>,
        pub(super) Field<[u8; 17], 13>,
        pub(super) Field<u8, 14>,
    );
    impl Visit for Base {
        #[inline(never)]
        fn children(&self) -> Node {
            let mut v = Vec::with_capacity(9);
            for _ in 0..9 {
                v.push(None);
            }
            Node::Children(v)
        }
        #[inline(never)]
        fn visit(&self, out: &mut Node) -> Code {
            group(
                out,
                [
                    &[&self.5],
                    &[&self.0],
                    &[&self.6],
                    &[&self.1],
                    &[&self.2],
                    &[&self.7],
                    &[&self.3],
                    &[&self.8],
                    &[&self.4],
                ],
            )
        }
    }
}
use inner::Base;
#[repr(C)]
struct Tail(Field<u64, 6>, Field<u8, 5>, Field<u8, 7>);
impl Visit for Tail {
    fn children(&self) -> Node {
        let mut v = Vec::with_capacity(3);
        for _ in 0..3 {
            v.push(None);
        }
        Node::Children(v)
    }
    fn visit(&self, out: &mut Node) -> Code {
        group(out, [&[&self.1], &[&self.0], &[&self.2]])
    }
}
#[repr(C)]
pub struct Pair(Base, Tail);
#[unsafe(no_mangle)]
pub fn pair(s: &Pair, o: &mut Node) -> Code {
    group(o, [&[&s.0], &[&s.1]])
}
fn main() {
    std::hint::black_box([
        pair as *const (),
        group::<3> as *const (),
        group::<9> as *const (),
        <Base as Visit>::children as *const (),
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    #[derive(Default)]
    struct Trace {
        calls: Vec<(usize, usize)>,
        created: Vec<usize>,
        stop: Option<usize>,
    }
    thread_local! {static TRACE:RefCell<Trace>=RefCell::default();}
    pub(super) fn apply(id: usize, f: *const (), _: &mut Node) -> Code {
        TRACE.with_borrow_mut(|t| {
            t.calls.push((id, f.addr()));
            if t.stop == Some(t.calls.len()) {
                Err(Error::Unseen2)
            } else {
                Ok(())
            }
        })
    }
    pub(super) fn init(id: usize, _: *const ()) -> Node {
        TRACE.with_borrow_mut(|t| t.created.push(id));
        slots(0)
    }
    fn slots(n: usize) -> Node {
        Node::Children((0..n).map(|_| None).collect())
    }
    fn value() -> Pair {
        let owned = || Owned(vec![], [0; 4]);
        Pair(
            Base(
                Field([0; 2]),
                Field(owned()),
                Field([0; 2]),
                Field(owned()),
                Field(1),
                Field(2),
                Field(3),
                Field([0; 17]),
                Field(4),
            ),
            Tail(Field(5), Field(6), Field(7)),
        )
    }
    #[test]
    fn order_and_reuse() {
        let s = value();
        assert_eq!((size_of::<Base>(), size_of::<Pair>()), (184, 200));
        let base = (&raw const s).addr();
        let expected = [
            (12, 152),
            (8, 0),
            (5, 160),
            (9, 16),
            (10, 72),
            (13, 161),
            (11, 88),
            (14, 178),
            (6, 144),
            (5, 192),
            (6, 184),
            (7, 193),
        ]
        .map(|(i, o)| (i, base + o));
        let mut out = slots(2);
        for first in [true, false] {
            assert_eq!(pair(&s, &mut out), Ok(()));
            let trace = TRACE.take();
            assert_eq!(trace.calls, expected);
            assert_eq!(trace.created.len(), if first { 12 } else { 0 });
        }
    }
    #[test]
    fn errors_and_counts() {
        let s = value();
        for n in [0, 1, 3] {
            assert_eq!(pair(&s, &mut slots(n)), Err(Error::ChildCount));
        }
        let mut out = Node::Children(vec![Some(slots(8)), None]);
        assert_eq!(pair(&s, &mut out), Err(Error::ChildCount));
        assert!(TRACE.take().calls.is_empty());
        for stop in [1, 9, 10, 12] {
            TRACE.with_borrow_mut(|t| t.stop = Some(stop));
            let mut out = slots(2);
            assert_eq!(pair(&s, &mut out), Err(Error::Unseen2));
            assert_eq!(TRACE.take().calls.len(), stop);
            let Node::Children(children) = out else {
                unreachable!()
            };
            assert_eq!(children[1].is_some(), stop > 9);
        }
    }
}
#[cfg(test)]
use tests::{apply, init};
