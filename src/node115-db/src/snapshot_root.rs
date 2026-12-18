//! Storage projection of #115's pre-reduction tree at 0x26b16d0. A missing
//! child occupies a slot. The root itself is always present.
use std::io::{BufWriter, Write};

pub enum SnapshotRoot<W: Write> {
    Children(Vec<Option<SnapshotRoot<W>>>),
    Leaf(Box<BufWriter<W>>),
}

impl<W: Write> SnapshotRoot<W> {
    /// Allocate absent child slots. #115 constructors 0x26e5530 and
    /// 0x3d29f50 instantiate this shape with two and sixteen slots.
    pub fn children<const N: usize>() -> Self {
        Self::Children((0..N).map(|_| None).collect())
    }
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
    fn constructors_preserve_absent_slots() {
        fn check<const N: usize>() {
            let SnapshotRoot::Children(mut slots) = SnapshotRoot::<io::Sink>::children::<N>() else {
                panic!("expected children");
            };
            assert_eq!(slots.len(), N);
            assert!(slots.iter().all(Option::is_none));
            if N > 0 {
                slots[0] = Some(SnapshotRoot::children::<0>());
                assert!(slots[1..].iter().all(Option::is_none));
            }
        }
        check::<0>();
        check::<1>();
        check::<2>();
        check::<16>();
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
