//! Storage projection of #115's pre-reduction tree at 0x26b16d0. A missing
//! child occupies a slot. The root itself is always present.
use std::io::{BufWriter, Write};

pub enum SnapshotRoot<W: Write> {
    Children(Vec<Option<SnapshotRoot<W>>>),
    Leaf(Box<BufWriter<W>>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, io, rc::Rc};

    struct Capture(Rc<RefCell<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn release_drains_only_present_leaves_in_slot_order() {
        let written = Rc::new(RefCell::new(Vec::new()));
        let leaf = |byte| {
            let mut writer = BufWriter::with_capacity(8, Capture(written.clone()));
            writer.write_all(&[byte]).unwrap();
            Some(SnapshotRoot::Leaf(Box::new(writer)))
        };
        let inner = SnapshotRoot::Children(vec![None, leaf(2), None, leaf(3)]);
        let root = SnapshotRoot::Children(vec![leaf(1), Some(inner), None, leaf(4)]);
        assert_eq!(std::mem::size_of::<SnapshotRoot<Capture>>(), 24);
        assert_eq!(std::mem::size_of::<Option<SnapshotRoot<Capture>>>(), 24);
        assert!(written.borrow().is_empty());
        drop(root);
        assert_eq!(*written.borrow(), [1, 2, 3, 4]);
    }
}
