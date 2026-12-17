//! Storage hash-tree visit boundary at #115 0x2b7f5b0 and 0x26e1660.
//! The caller can schedule distinct slots independently. Each source group
//! visits one slot in order and reuses a child once constructed.
use crate::snapshot_root::SnapshotRoot;
use std::io::Write;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum VisitError {
    Unknown0,
    Leaf,
    Unknown2,
    Count,
}

pub trait RootInput<W: Write>: Sync {
    fn visit(&self, out: &mut SnapshotRoot<W>) -> Result<(), VisitError>;
    fn create(&self) -> SnapshotRoot<W>;
}

pub const ROOT_SLOTS: usize = 59;

impl<W: Write> SnapshotRoot<W> {
    /// The leaf test precedes the length check at 0x2b7fc0f.
    pub fn root_slots(&mut self) -> Result<&mut [Option<Self>; ROOT_SLOTS], VisitError> {
        let Self::Children(slots) = self else {
            return Err(VisitError::Leaf);
        };
        slots
            .as_mut_slice()
            .try_into()
            .map_err(|_| VisitError::Count)
    }
}

/// A failed visit retains any child already constructed for that slot.
#[inline]
pub fn visit_group<W: Write>(
    slot: &mut Option<SnapshotRoot<W>>,
    group: &[&dyn RootInput<W>],
) -> Result<(), VisitError> {
    group
        .iter()
        .try_for_each(|input| input.visit(slot.get_or_insert_with(|| input.create())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{sink, BufWriter, Sink};
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Node = SnapshotRoot<Sink>;

    struct Input {
        created: AtomicUsize,
        visits: AtomicUsize,
        result: Result<(), VisitError>,
    }

    impl RootInput<Sink> for Input {
        fn create(&self) -> Node {
            self.created.fetch_add(1, Ordering::Relaxed);
            Node::Children(Vec::new())
        }
        fn visit(&self, out: &mut Node) -> Result<(), VisitError> {
            self.visits.fetch_add(1, Ordering::Relaxed);
            let Node::Children(children) = out else {
                panic!("unexpected leaf")
            };
            children.push(None);
            self.result
        }
    }

    #[test]
    fn only_a_59_child_container_can_launch() {
        let mut leaf = Node::Leaf(Box::new(BufWriter::new(sink())));
        assert!(matches!(leaf.root_slots(), Err(VisitError::Leaf)));
        assert_eq!(VisitError::Leaf as u8, 1);
        assert_eq!(VisitError::Count as u8, 3);
        for n in [0, 58, 59, 60] {
            let mut node = Node::Children((0..n).map(|_| None).collect());
            if n == 59 {
                assert_eq!(node.root_slots().unwrap().len(), n);
            } else {
                assert!(matches!(node.root_slots(), Err(VisitError::Count)));
            }
        }
    }

    #[test]
    fn create_once_reuse_and_stop_at_first_error() {
        let input = |result| Input {
            created: 0.into(),
            visits: 0.into(),
            result,
        };
        let ok = input(Ok(()));
        let fail = input(Err(VisitError::Unknown2));
        let mut slot = None;
        visit_group::<Sink>(&mut slot, &[]).unwrap();
        assert!(slot.is_none());
        visit_group(&mut slot, &[&ok]).unwrap();
        assert_eq!(visit_group(&mut slot, &[&ok, &fail, &ok]), fail.result);
        assert_eq!(ok.created.load(Ordering::Relaxed), 1);
        assert_eq!(fail.created.load(Ordering::Relaxed), 0);
        assert_eq!(ok.visits.load(Ordering::Relaxed), 2);
        assert!(matches!(slot, Some(Node::Children(v)) if v.len() == 3));
        let mut empty = None;
        assert_eq!(visit_group(&mut empty, &[&fail]), fail.result);
        assert!(empty.is_some());
    }
}
