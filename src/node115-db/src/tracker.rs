//! Slot 32 of a lower snapshot root. The records input owns its own
//! representation and traversal. The name precedes it in memory, and
//! the zero-sized marker is visited between the two.
use crate::{
    root_dispatch::{visit_group, RootInput, VisitError},
    snapshot_root::SnapshotRoot,
    tracker_name::{Marker, TrackerName},
};
use std::io::Write;

#[repr(C)]
pub struct Tracker<R> {
    pub name: TrackerName,
    pub records: R,
    pub marker: Marker,
}

impl<W: Write + Default, R: RootInput<W>> RootInput<W> for Tracker<R> {
    fn create(&self) -> SnapshotRoot<W> {
        SnapshotRoot::Children(vec![None, None, None])
    }

    fn visit(&self, out: &mut SnapshotRoot<W>) -> Result<(), VisitError> {
        let SnapshotRoot::Children(children) = out else {
            return Err(VisitError::Leaf);
        };
        let [name, marker, records] = children.as_mut_slice() else {
            return Err(VisitError::Count);
        };
        visit_group(name, &[&self.name])?;
        visit_group(marker, &[&self.marker])?;
        visit_group(records, &[&self.records])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufWriter;
    use std::mem::{offset_of, size_of};

    struct Records([u64; 4]);
    type Node = SnapshotRoot<Vec<u8>>;

    impl RootInput<Vec<u8>> for Records {
        fn create(&self) -> Node {
            Node::Children(Vec::new())
        }
        fn visit(&self, out: &mut Node) -> Result<(), VisitError> {
            let Node::Children(slot) = out else {
                return Err(VisitError::Leaf);
            };
            slot.push(None);
            Err(VisitError::Unknown2)
        }
    }

    fn input() -> Tracker<Records> {
        Tracker {
            name: TrackerName("ab".into()),
            records: Records([0; 4]),
            marker: Marker,
        }
    }

    #[test]
    fn memory_order_and_rejection_before_any_visit() {
        type T = Tracker<Records>;
        assert_eq!(size_of::<T>(), 56);
        assert_eq!(offset_of!(T, name), 0);
        assert_eq!(offset_of!(T, marker), 56);
        assert_eq!(offset_of!(T, records), 24);
        let tracker = input();
        assert_eq!(tracker.records.0.len(), 4);
        let mut leaf = Node::Leaf(Box::new(BufWriter::new(Vec::new())));
        assert_eq!(tracker.visit(&mut leaf), Err(VisitError::Leaf));
        for n in [0, 2, 4] {
            let mut out = Node::Children((0..n).map(|_| None).collect());
            assert_eq!(tracker.visit(&mut out), Err(VisitError::Count));
            let Node::Children(slots) = out else { panic!() };
            assert!(slots.iter().all(Option::is_none));
        }
    }

    #[test]
    fn stops_on_marker_error_then_reuses_name_and_propagates_record_error() {
        let tracker = input();
        let mut out = tracker.create();
        let Node::Children(slots) = &mut out else {
            panic!()
        };
        slots[1] = Some(Node::Children(vec![None]));
        assert_eq!(tracker.visit(&mut out), Err(VisitError::Count));
        let Node::Children(slots) = &mut out else {
            panic!()
        };
        assert!(slots[2].is_none());
        slots[1] = None;
        assert_eq!(tracker.visit(&mut out), Err(VisitError::Unknown2));
        let Node::Children(slots) = &out else {
            panic!()
        };
        let Some(Node::Leaf(name)) = &slots[0] else {
            panic!()
        };
        assert_eq!(name.buffer(), b"\x02\0\0\0\0\0\0\0ab".repeat(2));
        assert!(matches!(&slots[1], Some(Node::Children(v)) if v.is_empty()));
        assert!(matches!(&slots[2], Some(Node::Children(v)) if v.len() == 1));
    }
}
