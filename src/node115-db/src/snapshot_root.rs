//! Storage projection of #115's pre-reduction tree at 0x26b16d0. A missing
//! child occupies a slot. The root itself is always present.
use std::io::{BufWriter, Write};

pub enum SnapshotRoot<W: Write> {
    Children(Vec<Option<SnapshotRoot<W>>>),
    Leaf(Box<BufWriter<W>>),
}

impl<W: Write> SnapshotRoot<W> {
    /// The leaf constructors at #115 0x14193f0, 0x14196d0 and
    /// 0x3d5e820 use a 32 KiB buffer. The caller supplies the writer;
    /// this boundary does not reconstruct its hash state initialization.
    pub fn buffered_leaf(writer: W) -> Self {
        Self::Leaf(Box::new(BufWriter::with_capacity(32768, writer)))
    }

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
    fn leaf_capacity_and_flush_boundary() {
        let written = Rc::new(RefCell::new(Vec::new()));
        let SnapshotRoot::Leaf(mut writer) = SnapshotRoot::buffered_leaf(Capture(written.clone())) else {
            panic!("expected leaf");
        };
        assert_eq!(writer.capacity(), 32768);
        assert!(writer.buffer().is_empty());
        writer.write_all(&vec![7; 32767]).unwrap();
        assert!(written.borrow().is_empty());
        writer.write_all(&[8]).unwrap();
        assert_eq!(writer.buffer().len(), 32768);
        assert!(written.borrow().is_empty());
        writer.write_all(&[9]).unwrap();
        assert_eq!(written.borrow().len(), 32768);
        assert_eq!(written.borrow()[32767], 8);
        assert_eq!(writer.buffer(), &[9]);
        writer.flush().unwrap();
        assert_eq!(written.borrow().len(), 32769);
        assert_eq!(written.borrow()[32768], 9);
    }

    #[test]
    fn leaf_retains_bytes_when_writer_rejects_flush() {
        struct Reject;
        impl Write for Reject {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::InvalidData))
            }
            fn flush(&mut self) -> io::Result<()> { Ok(()) }
        }
        let SnapshotRoot::Leaf(mut writer) = SnapshotRoot::buffered_leaf(Reject) else {
            panic!("expected leaf");
        };
        writer.write_all(&[1, 2, 3]).unwrap();
        assert_eq!(writer.flush().unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(writer.buffer(), &[1, 2, 3]);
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
