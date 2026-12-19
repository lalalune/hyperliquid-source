#[allow(dead_code)]
#[path = "../RE-002-node115-elf-root-groups/groups.rs"]
mod model;
use model::{Error, Node, Visit, group};
type Code = Result<(), Error>;

// The three child implementations are opaque at this boundary.
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn apply(id: usize, field: *const (), out: &mut Node) -> Code;
    safe fn init(id: usize, field: *const ()) -> Node;
}

macro_rules! child {
    ($ty:ty, $id:expr) => {
        impl Visit for $ty {
            fn visit(&self, out: &mut Node) -> Code {
                apply($id, (&raw const *self).cast(), out)
            }
            fn children(&self) -> Node {
                init($id, (&raw const *self).cast())
            }
        }
    };
}

// Stand-in for storage with 32 bytes, alignment 8 and nontrivial drop.
#[repr(C)]
struct Rows(Vec<u64>, u64);
#[repr(C)]
struct Guard(u64, u64);

child!(Rows, 1);
child!(Option<f64>, 2);
child!(Guard, 3);

#[repr(C)]
pub struct Tracker {
    scalar: Option<f64>,
    rows: Rows,
    guard: Guard,
}

#[unsafe(no_mangle)]
pub fn stream(s: &Tracker, out: &mut Node) -> Code {
    group(out, [&[&s.rows], &[&s.scalar], &[&s.guard]])
}

fn main() {
    std::hint::black_box([stream as *const (), group::<1> as *const (), group::<2> as *const (), group::<3> as *const ()]);
}

#[cfg(test)]
mod controls {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Trace {
        calls: Vec<(usize, usize)>,
        created: Vec<usize>,
        fail: Option<usize>,
    }
    thread_local! {static LOG: RefCell<Trace> = RefCell::default();}

    pub(super) fn apply(id: usize, field: *const (), _: &mut Node) -> Code {
        LOG.with_borrow_mut(|log| {
            log.calls.push((id, field.addr()));
            if Some(id) == log.fail {
                Err(Error::Unseen2)
            } else {
                Ok(())
            }
        })
    }

    pub(super) fn init(id: usize, _: *const ()) -> Node {
        LOG.with_borrow_mut(|log| log.created.push(id));
        slots(0)
    }

    fn slots(n: usize) -> Node {
        Node::Children((0..n).map(|_| None).collect())
    }

    #[test]
    fn order_reuse_and_early_error() {
        let s = Tracker {
            scalar: Some(-0.0),
            rows: Rows(Vec::new(), 0),
            guard: Guard(1, 2),
        };
        assert_eq!((size_of::<Tracker>(), align_of::<Tracker>()), (64, 8));
        let base = (&raw const s).addr();
        let expected = [(1, base + 16), (2, base), (3, base + 48)];
        for n in [0, 2, 4] {
            assert_eq!(stream(&s, &mut slots(n)), Err(Error::ChildCount));
        }
        assert!(LOG.take().calls.is_empty());
        let mut out = slots(3);
        LOG.with_borrow_mut(|log| log.fail = Some(2));
        assert_eq!(stream(&s, &mut out), Err(Error::Unseen2));
        let partial = LOG.take();
        assert_eq!(partial.calls, expected[..2]);
        assert_eq!(partial.created, [1, 2]);
        assert_eq!(stream(&s, &mut out), Ok(()));
        let resumed = LOG.take();
        assert_eq!(resumed.calls, expected);
        assert_eq!(resumed.created, [3]);
        assert_eq!(stream(&s, &mut out), Ok(()));
        assert!(LOG.take().created.is_empty());
    }
}

#[cfg(test)]
use controls::{apply, init};
