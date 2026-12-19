#[allow(dead_code)]
#[path = "groups.rs"]
mod model;
use model::{Error, Node, Visit, group};
type Code = Result<(), Error>;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Unit([u8; 2048], u64, u64);
#[repr(C)]
struct Record([u64; 31], Unit);
#[repr(C)]
pub struct State([Record; 3], u64, inner::Rows);

#[inline(always)]
fn empty(n: usize) -> Node {
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(None)
    }
    Node::Children(v)
}
mod inner {
    use super::*;
    #[cfg(test)]
    use crate::trace::*;
    #[cfg(not(test))]
    unsafe extern "Rust" {
        safe fn visit_rows(s: &Rows, o: &mut Node) -> Code;
        safe fn triple(s: &[Unit; 3], o: &mut Node) -> Code;
        safe fn triple_init(s: &[Unit; 3]) -> Node;
        safe fn marker(s: &u64, o: &mut Node) -> Code;
        safe fn marker_init(s: &u64) -> Node;
    }
    #[repr(C)]
    pub struct Rows(pub Vec<u64>, pub u64);
    impl Visit for [Unit; 3] {
        #[inline(always)]
        fn visit(&self, o: &mut Node) -> Code {
            triple(self, o)
        }
        #[inline(always)]
        fn children(&self) -> Node {
            triple_init(self)
        }
    }
    impl Visit for u64 {
        #[inline(always)]
        fn visit(&self, o: &mut Node) -> Code {
            marker(self, o)
        }
        #[inline(always)]
        fn children(&self) -> Node {
            marker_init(self)
        }
    }
    impl Visit for Rows {
        #[inline(never)]
        fn visit(&self, o: &mut Node) -> Code {
            visit_rows(self, o)
        }
        #[inline(never)]
        fn children(&self) -> Node {
            empty(3)
        }
    }
    impl Visit for Option<[Unit; 3]> {
        #[inline(never)]
        fn visit(&self, o: &mut Node) -> Code {
            match self {
                Some(x) => group(o, [&[x], &[&1u64]]),
                None => group(o, [&[], &[&0u64]]),
            }
        }
        #[inline(never)]
        fn children(&self) -> Node {
            empty(2)
        }
    }
}
#[unsafe(no_mangle)]
pub fn project(s: &State, o: &mut Node) -> Code {
    let data = Some([s.0[0].1, s.0[1].1, s.0[2].1]);
    group(o, [&[&data], &[&s.2]])
}
fn main() {
    std::hint::black_box([
        project as *const (),
        <inner::Rows as Visit>::children as *const (),
        <Option<[Unit; 3]> as Visit>::children as *const (),
    ]);
}

#[cfg(test)]
mod trace {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Log {
        ids: Vec<(u8, u64, u64)>,
        flags: Vec<u64>,
        rows: Vec<usize>,
        fail: bool,
    }
    thread_local! {static LOG:RefCell<Log>=RefCell::default();}
    pub(super) fn triple_init(_: &[Unit; 3]) -> Node {
        empty(3)
    }
    pub(super) fn marker_init(_: &u64) -> Node {
        empty(0)
    }
    pub(super) fn marker(x: &u64, _: &mut Node) -> Code {
        LOG.with_borrow_mut(|l| l.flags.push(*x));
        Ok(())
    }
    pub(super) fn triple(x: &[Unit; 3], _: &mut Node) -> Code {
        LOG.with_borrow_mut(|l| {
            for item in x {
                l.ids.push((item.0[2047], item.1, item.2));
            }
            if l.fail { Err(Error::Unseen2) } else { Ok(()) }
        })
    }
    pub(super) fn visit_rows(s: &inner::Rows, _: &mut Node) -> Code {
        LOG.with_borrow_mut(|l| l.rows.push((&raw const *s).addr()));
        Ok(())
    }
    #[test]
    fn order_and_reuse() {
        let s = State(
            std::array::from_fn(|i| {
                Record([99; 31], Unit([i as u8; 2048], i as u64 + 4, i as u64 + 7))
            }),
            99,
            inner::Rows(vec![], 2),
        );
        assert_eq!((size_of::<State>(), align_of::<State>()), (6976, 8));
        assert_eq!(project(&s, &mut empty(1)), Err(Error::ChildCount));
        let mut out = empty(2);
        LOG.with_borrow_mut(|l| l.fail = true);
        assert_eq!(project(&s, &mut out), Err(Error::Unseen2));
        let l = LOG.take();
        assert!(l.flags.is_empty() && l.rows.is_empty());
        for _ in 0..2 {
            assert_eq!(project(&s, &mut out), Ok(()));
            let l = LOG.take();
            assert_eq!(l.ids, [(0, 4, 7), (1, 5, 8), (2, 6, 9)]);
            assert_eq!(l.flags, [1]);
            assert_eq!(l.rows, [(&raw const s).addr() + 0x1b20]);
        }
    }
    #[test]
    fn absent_marker() {
        let absent: Option<[Unit; 3]> = None;
        let mut out = empty(2);
        assert_eq!(absent.visit(&mut out), Ok(()));
        let l = LOG.take();
        assert!(l.ids.is_empty());
        assert_eq!(l.flags, [0]);
    }
}
