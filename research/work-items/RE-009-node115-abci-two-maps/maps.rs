#[allow(dead_code)]
#[path = "groups.rs"]
mod model;
use model::{Error, Node, Visit, group};
type Code = Result<(), Error>;
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn word(s: &u64, o: &mut Node) -> Code;
    safe fn init(s: &u64) -> Node;
    safe fn visit_rows(s: &inner::Rows, o: &mut Node) -> Code;
}
impl Visit for u64 {
    fn visit(&self, o: &mut Node) -> Code {
        word(self, o)
    }
    fn children(&self) -> Node {
        init(self)
    }
}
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
    #[repr(C)]
    pub struct Rows(pub Vec<u64>, pub u64);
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
}
#[repr(transparent)]
pub struct Entry(inner::Rows);
impl Visit for Entry {
    fn visit(&self, o: &mut Node) -> Code {
        group(o, [&[&self.0]])
    }
    fn children(&self) -> Node {
        empty(1)
    }
}
#[inline(never)]
pub fn seq(s: &[Entry; 2], o: &mut Node) -> Code {
    let all = s.each_ref().map(|x| x as &dyn Visit);
    group(o, [&all, &[&(s.len() as u64)]])
}
#[repr(transparent)]
pub struct Both([Entry; 2]);
#[unsafe(no_mangle)]
pub fn forward(b: &Both, o: &mut Node) -> Code {
    seq(&b.0, o)
}
#[unsafe(no_mangle)]
pub fn allocate(_b: &Both) -> Node {
    empty(2)
}
fn main() {
    std::hint::black_box([
        forward as *const (),
        allocate as *const (),
        <inner::Rows as Visit>::children as *const (),
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    #[derive(Default)]
    struct Trace {
        rows: Vec<(usize, usize)>,
        count: Vec<u64>,
        created: usize,
        stop: Option<usize>,
    }
    thread_local! {static LOG:RefCell<Trace>=RefCell::default();}
    pub(super) fn word(s: &u64, _: &mut Node) -> Code {
        LOG.with_borrow_mut(|l| l.count.push(*s));
        Ok(())
    }
    pub(super) fn init(_: &u64) -> Node {
        LOG.with_borrow_mut(|l| l.created += 1);
        empty(0)
    }
    pub(super) fn visit_rows(s: &inner::Rows, o: &mut Node) -> Code {
        let Node::Children(c) = o else { panic!() };
        assert_eq!(c.len(), 3);
        LOG.with_borrow_mut(|l| {
            l.rows.push(((&raw const *s).addr(), c.as_ptr().addr()));
            if l.stop == Some(l.rows.len()) {
                Err(Error::Unseen2)
            } else {
                Ok(())
            }
        })
    }
    fn value() -> Both {
        Both(std::array::from_fn(|i| {
            Entry(inner::Rows(vec![], i as u64))
        }))
    }
    #[test]
    fn shared_child_then_length() {
        let b = value();
        assert_eq!((size_of::<Both>(), align_of::<Both>()), (64, 8));
        let first = (&raw const b).addr();
        let mut out = allocate(&b);
        for call in 0..2 {
            assert_eq!(forward(&b, &mut out), Ok(()));
            let l = LOG.take();
            assert_eq!(l.count, [2]);
            assert_eq!(l.created, usize::from(call == 0));
            assert_eq!(l.rows, [(first, l.rows[0].1), (first + 32, l.rows[0].1)]);
        }
    }
    #[test]
    fn failure_before_length() {
        let b = value();
        for n in [0, 1, 3] {
            assert_eq!(forward(&b, &mut empty(n)), Err(Error::ChildCount));
        }
        let mut bad = Node::Children(vec![Some(empty(2)), None]);
        assert_eq!(forward(&b, &mut bad), Err(Error::ChildCount));
        assert!(LOG.take().rows.is_empty());
        for n in [1, 2] {
            LOG.with_borrow_mut(|l| l.stop = Some(n));
            assert_eq!(forward(&b, &mut allocate(&b)), Err(Error::Unseen2));
            let l = LOG.take();
            assert_eq!(l.rows.len(), n);
            assert!(l.count.is_empty());
            assert_eq!(l.created, 0);
        }
    }
}
#[cfg(test)]
use tests::{init, visit_rows, word};
